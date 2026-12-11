import com.badlogic.gdx.Application
import com.badlogic.gdx.Audio
import com.badlogic.gdx.Gdx
import com.badlogic.gdx.audio.Music
import com.badlogic.gdx.audio.Sound
import com.badlogic.gdx.files.FileHandle
import com.badlogic.gdx.utils.GdxRuntimeException
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStream
import java.security.DigestOutputStream
import java.security.MessageDigest
import java.util.Locale

/**
 * Wraps [Audio] so that [newSound] and [newMusic] work correctly when the
 * [FileHandle] originates from [CryptorFilesWrapper].
 *
 * ENABLED has been removed. The wrapper is always active when injected.
 * Non-encrypted audio files (CryptorFilesWrapper returns raw bytes when hasMagic=false)
 * are written to disk and played normally — no functional difference.
 *
 * Decrypted audio is published under a path-and-content digest in LibGDX's writable local
 * area. Only Android's package-matching main process and iOS app containers may reclaim
 * fixed stages or obsolete cache versions; App-Group storage is unsupported.
 */
class CryptorAudioWrapper(private val delegate: Audio) : Audio by delegate {

    /** Per-instance hooks keep filesystem failure tests isolated from other wrappers. */
    internal var exclusiveCacheOwnerOverrideForTesting: Boolean? = null
    internal var renameStageForTesting: ((File, File) -> Boolean)? = null

    companion object {
        private val fixedStageLock = Any()
        private val sweptKeyCacheRoots = HashSet<String>()
        private val sweptKeyCacheRootsLock = Any()

        /** Suffix for the reclaimable sandbox stage and unique desktop stages. */
        private const val PART_SUFFIX = ".part"

        /** The Android process owns app-wide cache cleanup only when its name exactly matches the package. */
        internal fun isAndroidMainProcess(commandLine: ByteArray?, packageName: String?): Boolean {
            if (packageName.isNullOrBlank()) return false
            val bytes = commandLine ?: return false
            val terminator = bytes.indexOf(0)
            if (terminator <= 0) return false
            return String(bytes, 0, terminator, Charsets.UTF_8) == packageName
        }

        private fun readAndroidProcessCommandLine(): ByteArray? = try {
            FileInputStream("/proc/self/cmdline").use { input ->
                val commandLine = ArrayList<Byte>()
                while (true) {
                    val next = input.read()
                    if (next < 0) return@use null
                    commandLine.add(next.toByte())
                    if (next == 0) return@use ByteArray(commandLine.size) { commandLine[it] }
                }
                @Suppress("UNREACHABLE_CODE")
                null
            }
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        }

        internal fun reflectPackageName(app: Application?): String? = try {
            app?.javaClass?.getMethod("getPackageName")?.invoke(app) as? String
        } catch (_: Exception) {
            null
        }

        /** Only Android's package-matching process and iOS app containers may perform destructive cleanup. */
        internal fun isExclusiveCacheOwner(appType: Application.ApplicationType?): Boolean = when (appType) {
            Application.ApplicationType.Android -> isAndroidMainProcess(
                readAndroidProcessCommandLine(),
                reflectPackageName(Gdx.app)
            )
            Application.ApplicationType.iOS -> true // App-Group storage is unsupported.
            else -> false
        }

        private fun normalizePath(path: String): String = path.replace('\\', '/')

        /** A non-exclusive early load cannot consume the later process-owned sweep. */
        internal fun cleanupOldKeyCacheDirectories(
            parent: File,
            currentKeyHash: String,
            exclusiveOwner: Boolean
        ) {
            if (!exclusiveOwner || !parent.isDirectory) return
            synchronized(sweptKeyCacheRootsLock) {
                if (!sweptKeyCacheRoots.add(parent.absoluteFile.path)) return
                parent.listFiles()?.forEach { sibling ->
                    if (sibling.isDirectory && sibling.name != currentKeyHash) {
                        sibling.deleteRecursively()
                    }
                }
            }
        }

        private fun cleanupOldLocalCaches(currentKeyHash: String, exclusiveOwner: Boolean) {
            if (!exclusiveOwner) return
            val cacheRoot = Gdx.files.local("cryptor")
            if (cacheRoot.exists()) {
                cleanupOldKeyCacheDirectories(cacheRoot.file(), currentKeyHash, exclusiveOwner)
            }
        }

        private fun localCacheFile(kind: String, path: String, exclusiveOwner: Boolean): FileHandle {
            val normalizedPath = normalizePath(path)
            val currentKeyHash = keyHash()
            cleanupOldLocalCaches(currentKeyHash, exclusiveOwner)
            val localFile = Gdx.files.local(
                "cryptor/$currentKeyHash/$kind/${buildCacheFileName(normalizedPath)}"
            )
            localFile.parent().mkdirs()
            return localFile
        }

        private fun keyHash(): String {
            val magic = AesFileEncryptor.deriveMagic(CryptorFilesWrapper.masterKey())
            return magic.joinToString("") { "%02x".format(it) }
        }

        internal fun buildCacheFileName(path: String): String {
            val normalized = path.replace('\\', '/')
            val digest = MessageDigest
                .getInstance("SHA-256")
                .digest(normalized.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
            val ext = normalized.substringAfterLast('.', "")
                .takeIf { it.isNotEmpty() && !it.contains('/') }
                ?.let { ".${it.lowercase(Locale.ROOT)}" }
                ?: ""
            return "cryptor_${digest}${ext}"
        }

        internal fun buildContentAddressedCacheFileName(path: String, contentDigest: ByteArray): String {
            require(contentDigest.size == 32) { "Expected a SHA-256 content digest, got ${contentDigest.size} bytes" }
            val pathName = buildCacheFileName(path)
            val extensionStart = pathName.lastIndexOf('.').takeIf { it > 0 }
            val base = if (extensionStart == null) pathName else pathName.substring(0, extensionStart)
            val extension = if (extensionStart == null) "" else pathName.substring(extensionStart)
            val content = contentDigest.take(8).joinToString("") { "%02x".format(it) }
            return "${base}_$content$extension"
        }

        /** libGDX 1.14.0 DefaultAndroidFiles uses getFilesDir(), matching the old cache/../files root. */
        internal fun resolveAudioCacheParent(
            appType: Application.ApplicationType?,
            tmpDir: File,
            androidLocalAudioDir: File?
        ): File = if (appType == Application.ApplicationType.Android) {
            requireNotNull(androidLocalAudioDir) { "Android local cache root is unavailable" }
        } else {
            File(tmpDir, "cryptor_audio")
        }

        private fun resolveAudioDir(
            appType: Application.ApplicationType?,
            exclusiveOwner: Boolean
        ): File {
            val tmpDir = File(System.getProperty("java.io.tmpdir", "."))
            val androidLocalAudioDir = if (appType == Application.ApplicationType.Android) {
                Gdx.files.local("cryptor_audio").file()
            } else {
                null
            }
            val parentDir = resolveAudioCacheParent(appType, tmpDir, androidLocalAudioDir)
            val currentDir = File(parentDir, keyHash())
            cleanupOldKeyCacheDirectories(parentDir, currentDir.name, exclusiveOwner)
            currentDir.mkdirs()
            return currentDir
        }

        /**
         * Materialize decrypted bytes in LibGDX's writable local area. iOS bundles are
         * read-only; audio backends and some native loaders need a real filesystem path.
         * The key-scoped directory prevents a cache from an older app key being reused.
         */
        internal fun materialize(kind: String, path: String, bytes: ByteArray): FileHandle =
            materialize(kind, path, bytes, Gdx.app?.type)

        internal fun materialize(
            kind: String,
            path: String,
            bytes: ByteArray,
            appType: Application.ApplicationType?
        ): FileHandle {
            val exclusiveOwner = isExclusiveCacheOwner(appType)
            val normalizedPath = normalizePath(path)
            val baseFile = localCacheFile(kind, normalizedPath, exclusiveOwner).file()
            val published = publishBytes(baseFile, normalizedPath, bytes, exclusiveOwner)
            return Gdx.files.absolute(published.absolutePath)
        }

        private fun publishBytes(
            baseTarget: File,
            path: String,
            bytes: ByteArray,
            exclusiveOwner: Boolean
        ): File = publishContent(
            baseTarget,
            path,
            exclusiveOwner,
            { staging, destination -> staging.renameTo(destination) }
        ) { output ->
            output.write(bytes)
            bytes.size.toLong()
        }

        private fun publishContent(
            baseTarget: File,
            path: String,
            exclusiveOwner: Boolean,
            renameStage: (File, File) -> Boolean,
            writeContent: (OutputStream) -> Long
        ): File = if (exclusiveOwner) {
            synchronized(fixedStageLock) {
                publishContentLocked(baseTarget, path, exclusiveOwner, renameStage, writeContent)
            }
        } else {
            publishContentLocked(baseTarget, path, exclusiveOwner, renameStage, writeContent)
        }

        private fun publishContentLocked(
            baseTarget: File,
            path: String,
            exclusiveOwner: Boolean,
            renameStage: (File, File) -> Boolean,
            writeContent: (OutputStream) -> Long
        ): File {
            var partial: File? = null
            try {
                val parent = baseTarget.absoluteFile.parentFile
                    ?: throw IOException("Could not resolve cache parent for $path at ${baseTarget.absolutePath}")
                val staging = if (exclusiveOwner) {
                    File(parent, baseTarget.name + PART_SUFFIX)
                } else {
                    File.createTempFile(baseTarget.name + ".", PART_SUFFIX, parent)
                }
                partial = staging
                val digest = MessageDigest.getInstance("SHA-256")
                val size = FileOutputStream(staging).use { output ->
                    val digestOutput = DigestOutputStream(output, digest)
                    val copied = writeContent(digestOutput)
                    digestOutput.flush()
                    output.fd.sync()
                    copied
                }
                if (size == 0L) throw GdxRuntimeException("Decrypted audio file is empty: $path")
                if (staging.length() != size) {
                    throw IOException("Audio size mismatch for $path (expected $size, got ${staging.length()})")
                }

                val finalTarget = File(
                    parent,
                    buildContentAddressedCacheFileName(path, digest.digest())
                )
                if (finalTarget.exists()) {
                    if (finalTarget.isFile && finalTarget.length() == size) {
                        cleanupOlderContentVersions(baseTarget, finalTarget, exclusiveOwner)
                        return finalTarget
                    }
                    throw IOException(
                        "Content-addressed audio final conflicts for $path: target=${finalTarget.absolutePath} " +
                            "(exists=true, size=${finalTarget.length()}), stage=${staging.absolutePath} (size=$size)"
                    )
                }

                if (renameStage(staging, finalTarget)) {
                    if (finalTarget.isFile && finalTarget.length() == size) {
                        cleanupOlderContentVersions(baseTarget, finalTarget, exclusiveOwner)
                        return finalTarget
                    }
                } else if (finalTarget.isFile && finalTarget.length() == size) {
                    cleanupOlderContentVersions(baseTarget, finalTarget, exclusiveOwner)
                    return finalTarget
                }

                throw IOException(
                    "Could not publish decrypted audio for $path: stage=${staging.absolutePath} " +
                        "(exists=${staging.exists()}, size=${if (staging.exists()) staging.length() else "missing"}), " +
                        "target=${finalTarget.absolutePath} " +
                        "(exists=${finalTarget.exists()}, size=${if (finalTarget.exists()) finalTarget.length() else "missing"}; " +
                        "expected $size bytes)"
                )
            } catch (failure: IOException) {
                throw GdxRuntimeException("Could not materialize decrypted audio for $path", failure)
            } finally {
                partial?.let { if (it.exists()) it.delete() }
            }
        }

        private fun cleanupOlderContentVersions(baseTarget: File, finalTarget: File, exclusiveOwner: Boolean) {
            if (!exclusiveOwner) return
            if (baseTarget != finalTarget && baseTarget.isFile) baseTarget.delete()
            val baseName = baseTarget.name
            val extensionStart = baseName.lastIndexOf('.').takeIf { it > 0 }
            val base = if (extensionStart == null) baseName else baseName.substring(0, extensionStart)
            val extension = if (extensionStart == null) "" else baseName.substring(extensionStart)
            val prefix = "${base}_"
            finalTarget.parentFile.listFiles()?.forEach { sibling ->
                if (sibling != finalTarget && sibling.isFile && sibling.name.startsWith(prefix) &&
                    sibling.name.endsWith(extension)
                ) {
                    val version = sibling.name.removePrefix(prefix).let {
                        if (extension.isEmpty()) it else it.removeSuffix(extension)
                    }
                    if (version.length == 16 && version.all { it in '0'..'9' || it in 'a'..'f' }) {
                        sibling.delete()
                    }
                }
            }
        }

    }

    override fun newSound(fileHandle: FileHandle): Sound =
        createGuarded(fileHandle) { delegate.newSound(it) }

    override fun newMusic(fileHandle: FileHandle): Music =
        createGuarded(fileHandle) { delegate.newMusic(it) }

    private fun toAbsoluteTempHandle(
        fileHandle: FileHandle,
        appType: Application.ApplicationType?,
        exclusiveOwner: Boolean
    ): FileHandle {
        val path   = fileHandle.path()
        if (appType == Application.ApplicationType.iOS) {
            val localFile = materializeAudio("audio", path, fileHandle, exclusiveOwner)
            return Gdx.files.absolute(localFile.file().absolutePath)
        }

        val file = publish(
            fileHandle,
            File(resolveAudioDir(appType, exclusiveOwner), buildCacheFileName(path)),
            path,
            exclusiveOwner
        )
        CryptorDiagnostics.log("audio materialized: $path (${file.length()} bytes) -> ${file.absolutePath}")
        return Gdx.files.absolute(file.absolutePath)
    }

    /** Materialize audio directly from its source stream in the writable LibGDX local area. */
    private fun materializeAudio(
        kind: String,
        path: String,
        source: FileHandle,
        exclusiveOwner: Boolean
    ): FileHandle {
        val normalizedPath = normalizePath(path)
        val localFile = localCacheFile(kind, normalizedPath, exclusiveOwner)
        val published = publish(source, localFile.file(), path, exclusiveOwner)
        return Gdx.files.absolute(published.absolutePath)
    }

    /** Streams decrypted bytes to a stage and publishes to their content-addressed final. */
    private fun publish(
        source: FileHandle,
        target: File,
        path: String,
        exclusiveOwner: Boolean
    ): File = publish(source, target, path, exclusiveOwner, renameStageForTesting ?: { staging, destination ->
        staging.renameTo(destination)
    })

    /** Test seam injects the rename result without exposing any shared-final deletion operation. */
    internal fun publishForTesting(
        source: FileHandle,
        target: File,
        path: String,
        exclusiveOwner: Boolean,
        renameStage: (File, File) -> Boolean = { staging, destination -> staging.renameTo(destination) }
    ): File = publish(source, target, path, exclusiveOwner, renameStage)

    private fun publish(
        source: FileHandle,
        target: File,
        path: String,
        exclusiveOwner: Boolean,
        renameStage: (File, File) -> Boolean
    ): File = publishContent(
        target,
        path,
        exclusiveOwner,
        renameStage
    ) { output -> copyAudioTo(source, output) }

    private fun copyAudioTo(source: FileHandle, output: OutputStream): Long {
        val wrapped = source as? CryptorFilesWrapper.CryptorFileHandle
        if (wrapped != null) return wrapped.writeAudioTo(output)
        return source.read().use { input -> input.copyTo(output) }
    }

    private fun <T> createGuarded(fileHandle: FileHandle, create: (FileHandle) -> T): T {
        val appType = Gdx.app?.type
        val exclusiveOwner = exclusiveCacheOwnerOverrideForTesting
            ?: isExclusiveCacheOwner(appType)
        val handle = toAbsoluteTempHandle(fileHandle, appType, exclusiveOwner)
        return try {
            create(handle)
        } catch (failure: RuntimeException) {
            // Re-read and republish once; a content-addressed hit can only reuse the same bytes.
            try {
                create(toAbsoluteTempHandle(fileHandle, appType, exclusiveOwner))
            } catch (retry: RuntimeException) {
                retry.addSuppressed(failure)
                throw retry
            }
        }
    }
}
