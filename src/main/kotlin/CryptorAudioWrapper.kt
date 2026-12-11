import com.badlogic.gdx.Application
import com.badlogic.gdx.Audio
import com.badlogic.gdx.Files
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
import java.util.concurrent.ConcurrentHashMap

/**
 * Wraps [Audio] so that [newSound] and [newMusic] work correctly when the
 * [FileHandle] originates from [CryptorFilesWrapper].
 *
 * ENABLED has been removed. The wrapper is always active when injected.
 * Non-encrypted audio files (CryptorFilesWrapper returns raw bytes when hasMagic=false)
 * are written to disk and played normally — no functional difference.
 *
 * Decrypted audio is published under a path-and-content digest in LibGDX's writable local
 * area. Superseded versions under the active key remain for existing readers until the key
 * changes; their count is bounded by shipped app/key updates. Only eligible owners sweep
 * prior-key directories. App-Group storage is unsupported.
 */
class CryptorAudioWrapper(private val delegate: Audio) : Audio by delegate {

    /** Per-instance hooks keep filesystem failure tests isolated from other wrappers. */
    internal var exclusiveCacheOwnerOverrideForTesting: Boolean? = null
    internal var renameStageForTesting: ((File, File) -> Boolean)? = null

    companion object {
        private val fixedStageLock = Any()
        private val sweptKeyCacheRoots = HashSet<String>()
        private val sweptKeyCacheRootsLock = Any()
        private val audioMaterializationMemo = ConcurrentHashMap<AudioMemoKey, AudioMemoEntry>()

        private data class AudioMemoKey(
            val sourceType: String,
            val normalizedPath: String,
            val cacheRoot: String,
            val keyHash: String,
            val kind: String
        )

        private data class AudioMemoEntry(val file: File, val expectedLength: Long)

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
            val content = contentDigest.joinToString("") { "%02x".format(it) }
            return "${base}_$content$extension"
        }

        internal fun clearAudioMemoForTesting() = audioMaterializationMemo.clear()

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

        private fun audioMemoKey(
            source: FileHandle,
            path: String,
            kind: String,
            appType: Application.ApplicationType?,
            exclusiveOwner: Boolean
        ): AudioMemoKey? {
            val sourceType = source.type()
            if (sourceType != Files.FileType.Internal && sourceType != Files.FileType.Classpath) return null
            val knownPackagedHandle = source is CryptorFilesWrapper.CryptorFileHandle ||
                source.javaClass == FileHandle::class.java ||
                source.javaClass.name.startsWith("com.badlogic.gdx.backends.")
            if (!knownPackagedHandle) return null
            val normalizedPath = normalizePath(path)
            val currentKeyHash = keyHash()
            val cacheRoot = if (appType == Application.ApplicationType.iOS) {
                localCacheFile("audio", normalizedPath, exclusiveOwner).file().parentFile
            } else {
                resolveAudioDir(appType, exclusiveOwner)
            }
            return AudioMemoKey(
                sourceType.name,
                normalizedPath,
                cacheRoot.absoluteFile.path,
                currentKeyHash,
                kind
            )
        }

        private fun memoizedAudioFile(key: AudioMemoKey?): FileHandle? {
            key ?: return null
            val entry = audioMaterializationMemo[key] ?: return null
            if (entry.file.isFile && entry.file.length() == entry.expectedLength) {
                return Gdx.files.absolute(entry.file.absolutePath)
            }
            audioMaterializationMemo.remove(key, entry)
            return null
        }

        private fun rememberAudioFile(key: AudioMemoKey?, file: File) {
            if (key != null) audioMaterializationMemo[key] = AudioMemoEntry(file, file.length())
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
            val published = publishBytes(baseFile, normalizedPath, bytes, exclusiveOwner, requireNonEmpty = kind == "audio")
            return Gdx.files.absolute(published.absolutePath)
        }

        private fun publishBytes(
            baseTarget: File,
            path: String,
            bytes: ByteArray,
            exclusiveOwner: Boolean,
            requireNonEmpty: Boolean
        ): File = publishContent(
            baseTarget,
            path,
            exclusiveOwner,
            { staging, destination -> staging.renameTo(destination) },
            requireNonEmpty,
            repairRejectedFile = null
        ) { output ->
            output.write(bytes)
            bytes.size.toLong()
        }

        private fun publishContent(
            baseTarget: File,
            path: String,
            exclusiveOwner: Boolean,
            renameStage: (File, File) -> Boolean,
            requireNonEmpty: Boolean,
            repairRejectedFile: File?,
            writeContent: (OutputStream) -> Long
        ): File = if (exclusiveOwner) {
            synchronized(fixedStageLock) {
                publishContentLocked(
                    baseTarget, path, exclusiveOwner, renameStage, requireNonEmpty, repairRejectedFile, writeContent
                )
            }
        } else {
            publishContentLocked(
                baseTarget, path, exclusiveOwner, renameStage, requireNonEmpty, repairRejectedFile, writeContent
            )
        }

        private fun publishContentLocked(
            baseTarget: File,
            path: String,
            exclusiveOwner: Boolean,
            renameStage: (File, File) -> Boolean,
            requireNonEmpty: Boolean,
            repairRejectedFile: File?,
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
                if (requireNonEmpty && size == 0L) throw GdxRuntimeException("Decrypted audio file is empty: $path")
                if (staging.length() != size) {
                    throw IOException("Audio size mismatch for $path (expected $size, got ${staging.length()})")
                }

                val expectedDigest = digest.digest()
                if (!matchesContent(staging, size, expectedDigest)) {
                    throw IOException("Staged audio content failed SHA-256 verification for $path at ${staging.absolutePath}")
                }
                val finalTarget = File(parent, buildContentAddressedCacheFileName(path, expectedDigest))
                val recoveryTarget = recoveredTarget(finalTarget)
                val rejected = repairRejectedFile?.absoluteFile

                if (rejected != null) {
                    if (!exclusiveOwner && rejected == recoveryTarget.absoluteFile) {
                        throw publishFailure(path, staging, finalTarget, recoveryTarget, size)
                    }
                    if (exclusiveOwner) {
                        val replaceTarget = if (finalTarget.isDirectory) recoveryTarget else finalTarget
                        val repaired = installStage(
                            replaceTarget, staging, size, expectedDigest,
                            allowReplace = true,
                            wasRejected = rejected == replaceTarget.absoluteFile,
                            renameStage = renameStage
                        ) ?: if (replaceTarget == finalTarget) {
                            installStage(
                                recoveryTarget, staging, size, expectedDigest,
                                allowReplace = true,
                                wasRejected = rejected == recoveryTarget.absoluteFile,
                                renameStage = renameStage
                            )
                        } else {
                            null
                        }
                        return repaired ?: throw publishFailure(path, staging, finalTarget, recoveryTarget, size)
                    }

                    return installStage(
                        recoveryTarget, staging, size, expectedDigest,
                        allowReplace = false,
                        wasRejected = false,
                        renameStage = renameStage
                    ) ?: throw publishFailure(path, staging, finalTarget, recoveryTarget, size)
                }

                val validFinal = matchesContent(finalTarget, size, expectedDigest)
                if (validFinal) return finalTarget

                val installedFinal = installStage(
                    finalTarget, staging, size, expectedDigest,
                    allowReplace = exclusiveOwner && finalTarget.isFile,
                    wasRejected = false,
                    renameStage = renameStage
                )
                if (installedFinal != null) return installedFinal

                val installedRecovery = installStage(
                    recoveryTarget, staging, size, expectedDigest,
                    allowReplace = exclusiveOwner,
                    wasRejected = false,
                    renameStage = renameStage
                )
                return installedRecovery ?: throw publishFailure(path, staging, finalTarget, recoveryTarget, size)
            } catch (failure: IOException) {
                throw GdxRuntimeException("Could not materialize decrypted audio for $path", failure)
            } finally {
                partial?.let { if (it.exists()) it.delete() }
            }
        }

        private fun recoveredTarget(finalTarget: File): File {
            val name = finalTarget.name
            val extensionStart = name.lastIndexOf('.').takeIf { it > 0 }
            val base = if (extensionStart == null) name else name.substring(0, extensionStart)
            val extension = if (extensionStart == null) "" else name.substring(extensionStart)
            return File(finalTarget.parentFile, "$base.recovered$extension")
        }

        private fun installStage(
            target: File,
            staging: File,
            expectedLength: Long,
            expectedDigest: ByteArray,
            allowReplace: Boolean,
            wasRejected: Boolean,
            renameStage: (File, File) -> Boolean
        ): File? {
            if (target.exists()) {
                if (!wasRejected && matchesContent(target, expectedLength, expectedDigest)) return target
                if (!allowReplace || !target.isFile || !target.delete()) return null
            }
            if (renameStage(staging, target) && matchesContent(target, expectedLength, expectedDigest)) return target
            return if (!wasRejected && matchesContent(target, expectedLength, expectedDigest)) target else null
        }

        private fun matchesContent(file: File, expectedLength: Long, expectedDigest: ByteArray): Boolean {
            if (!file.isFile || file.length() != expectedLength) return false
            return try {
                val digest = MessageDigest.getInstance("SHA-256")
                FileInputStream(file).use { input ->
                    val buffer = ByteArray(32 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        digest.update(buffer, 0, count)
                    }
                }
                MessageDigest.isEqual(digest.digest(), expectedDigest)
            } catch (_: IOException) {
                false
            }
        }

        private fun publishFailure(path: String, stage: File, finalTarget: File, recoveryTarget: File, size: Long) =
            IOException(
                "Could not publish decrypted audio for $path: stage=${stage.absolutePath} " +
                    "(exists=${stage.exists()}, size=${if (stage.exists()) stage.length() else "missing"}), " +
                    "target=${finalTarget.absolutePath} " +
                    "(exists=${finalTarget.exists()}, size=${if (finalTarget.exists()) finalTarget.length() else "missing"}), " +
                "recovery=${recoveryTarget.absolutePath} " +
                    "(exists=${recoveryTarget.exists()}, size=${if (recoveryTarget.exists()) recoveryTarget.length() else "missing"}; " +
                    "expected $size bytes)"
            )

    }

    override fun newSound(fileHandle: FileHandle): Sound =
        createGuarded(fileHandle, "sound") { delegate.newSound(it) }

    override fun newMusic(fileHandle: FileHandle): Music =
        createGuarded(fileHandle, "music") { delegate.newMusic(it) }

    private fun toAbsoluteTempHandle(
        fileHandle: FileHandle,
        appType: Application.ApplicationType?,
        exclusiveOwner: Boolean,
        kind: String,
        memoKey: AudioMemoKey?,
        repairRejectedFile: File? = null
    ): FileHandle {
        val path = fileHandle.path()
        if (repairRejectedFile == null) memoizedAudioFile(memoKey)?.let { return it }
        val normalizedPath = normalizePath(path)
        val baseFile = if (appType == Application.ApplicationType.iOS) {
            localCacheFile("audio", normalizedPath, exclusiveOwner).file()
        } else {
            File(resolveAudioDir(appType, exclusiveOwner), buildCacheFileName(normalizedPath))
        }
        val file = publish(
            fileHandle,
            baseFile,
            path,
            exclusiveOwner,
            repairRejectedFile
        )
        rememberAudioFile(memoKey, file)
        CryptorDiagnostics.log("audio materialized: $path (${file.length()} bytes) -> ${file.absolutePath}")
        return Gdx.files.absolute(file.absolutePath)
    }

    /** Streams decrypted bytes to a stage and publishes to their content-addressed final. */
    private fun publish(
        source: FileHandle,
        target: File,
        path: String,
        exclusiveOwner: Boolean,
        repairRejectedFile: File? = null
    ): File = publish(source, target, path, exclusiveOwner, renameStageForTesting ?: { staging, destination ->
        staging.renameTo(destination)
    }, repairRejectedFile)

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
        renameStage: (File, File) -> Boolean,
        repairRejectedFile: File? = null
    ): File = publishContent(
        target,
        path,
        exclusiveOwner,
        renameStage,
        requireNonEmpty = true,
        repairRejectedFile = repairRejectedFile,
    ) { output -> copyAudioTo(source, output) }

    private fun copyAudioTo(source: FileHandle, output: OutputStream): Long {
        val wrapped = source as? CryptorFilesWrapper.CryptorFileHandle
        if (wrapped != null) return wrapped.writeAudioTo(output)
        return source.read().use { input -> input.copyTo(output) }
    }

    private fun <T> createGuarded(fileHandle: FileHandle, kind: String, create: (FileHandle) -> T): T {
        val appType = Gdx.app?.type
        val exclusiveOwner = exclusiveCacheOwnerOverrideForTesting
            ?: isExclusiveCacheOwner(appType)
        val path = fileHandle.path()
        val memoKey = audioMemoKey(fileHandle, path, kind, appType, exclusiveOwner)
        val handle = toAbsoluteTempHandle(fileHandle, appType, exclusiveOwner, kind, memoKey)
        return try {
            create(handle)
        } catch (failure: RuntimeException) {
            if (memoKey != null) audioMaterializationMemo.remove(memoKey)
            try {
                create(
                    toAbsoluteTempHandle(
                        fileHandle,
                        appType,
                        exclusiveOwner,
                        kind,
                        memoKey,
                        handle.file()
                    )
                )
            } catch (retry: RuntimeException) {
                retry.addSuppressed(failure)
                throw retry
            }
        }
    }
}
