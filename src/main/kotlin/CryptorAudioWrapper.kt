import com.badlogic.gdx.Application
import com.badlogic.gdx.Audio
import com.badlogic.gdx.Gdx
import com.badlogic.gdx.audio.Music
import com.badlogic.gdx.audio.Sound
import com.badlogic.gdx.files.FileHandle
import com.badlogic.gdx.utils.GdxRuntimeException
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStream
import java.security.MessageDigest
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Wraps [Audio] so that [newSound] and [newMusic] work correctly when the
 * [FileHandle] originates from [CryptorFilesWrapper].
 *
 * ENABLED has been removed. The wrapper is always active when injected.
 * Non-encrypted audio files (CryptorFilesWrapper returns raw bytes when hasMagic=false)
 * are written to disk and played normally — no functional difference.
 *
 * On iOS, decrypted audio is cached in LibGDX's writable local area because bundle
 * resources are read-only. Only the Android main process and an iOS app container are
 * treated as exclusive cache owners; desktop and Android secondary processes may share files.
 */
class CryptorAudioWrapper(private val delegate: Audio) : Audio by delegate {

    /** Per-instance hooks keep filesystem failure tests isolated from other wrappers. */
    internal var exclusiveCacheOwnerOverrideForTesting: Boolean? = null
    internal var renameStageForTesting: ((File, File) -> Boolean)? = null
    internal var deleteTargetForTesting: ((File) -> Boolean)? = null

    companion object {
        /**
         * Shared iOS cache owner and existing synchronization boundary. Cache-miss rechecks,
         * writes, publication, and invalidation use this monitor to preserve same-process
         * coordination without a second lock protocol; unrelated local materializations also
         * serialize, which remains an accepted tradeoff.
         */
        private val materializedCache = ConcurrentHashMap<String, FileHandle>()
        private val audioFileCache = ConcurrentHashMap<String, File>()
        private val sweptKeyCacheRoots = ConcurrentHashMap<String, Boolean>()

        /** Suffix for the reclaimable sandbox stage and unique desktop stages. */
        private const val PART_SUFFIX = ".part"

        /** Parse Android's NUL-terminated /proc/self/cmdline; unreadable/invalid means non-exclusive. */
        internal fun isAndroidMainProcess(readCommandLine: () -> ByteArray?): Boolean {
            val commandLine = try {
                readCommandLine()
            } catch (_: IOException) {
                return false
            } catch (_: SecurityException) {
                return false
            } ?: return false
            val terminator = commandLine.indexOf(0)
            if (terminator <= 0) return false
            return !String(commandLine, 0, terminator, Charsets.UTF_8).contains(':')
        }

        private fun readAndroidProcessCommandLine(): ByteArray? = try {
            BufferedInputStream(FileInputStream("/proc/self/cmdline")).use { input ->
                val commandLine = ByteArrayOutputStream()
                while (true) {
                    val next = input.read()
                    if (next < 0) return@use null
                    commandLine.write(next)
                    if (next == 0) return@use commandLine.toByteArray()
                }
                @Suppress("UNREACHABLE_CODE")
                null
            }
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        }

        /** True only where this app instance exclusively owns the selected cache root. */
        internal fun isExclusiveCacheOwner(
            appType: Application.ApplicationType?,
            readCommandLine: () -> ByteArray? = ::readAndroidProcessCommandLine
        ): Boolean = when (appType) {
            // Consumer apps target minSdk 24 and currently declare no android:process; still fail closed for pkg:remote.
            Application.ApplicationType.Android -> isAndroidMainProcess(readCommandLine)
            Application.ApplicationType.iOS -> true // App extensions have separate containers; App-Group storage is unsupported.
            else -> false
        }

        private fun normalizePath(path: String): String = path.replace('\\', '/')

        private fun materializedCacheKey(kind: String, path: String): String =
            "$kind:${normalizePath(path)}"

        private fun cachedMaterialization(cacheKey: String, expectedLength: Long?): FileHandle? {
            val cached = materializedCache[cacheKey] ?: return null
            if (!cached.exists()) return null
            val length = cached.length()
            return cached.takeIf {
                if (expectedLength == null) length > 0L else length == expectedLength
            }
        }

        /** A non-exclusive early load cannot consume the later process-owned sweep. */
        internal fun cleanupOldKeyCacheDirectories(
            parent: File,
            currentKeyHash: String,
            exclusiveOwner: Boolean
        ) {
            if (!exclusiveOwner || !parent.isDirectory) return
            if (sweptKeyCacheRoots.putIfAbsent(parent.absoluteFile.path, true) != null) return
            parent.listFiles()?.forEach { sibling ->
                if (sibling.isDirectory && sibling.name != currentKeyHash) {
                    sibling.deleteRecursively()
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
            val cacheKey = materializedCacheKey(kind, normalizedPath)
            synchronized(materializedCache) {
                val cached = cachedMaterialization(cacheKey, bytes.size.toLong())
                if (cached != null) {
                    return cached
                }

                val localFile = localCacheFile(kind, normalizedPath, exclusiveOwner)
                localFile.writeBytes(bytes, false)
                if (localFile.length() != bytes.size.toLong()) {
                    localFile.delete()
                    throw GdxRuntimeException(
                        "Decrypted cache size mismatch for $normalizedPath " +
                            "(expected ${bytes.size}, got ${localFile.length()})"
                    )
                }
                materializedCache[cacheKey] = localFile
                return localFile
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
            val cacheKey = materializedCacheKey("audio", path)
            val cached = cachedMaterialization(cacheKey, null)
            if (cached != null) {
                return Gdx.files.absolute(cached.file().absolutePath)
            }

            val localFile = materializeAudio("audio", path, fileHandle, exclusiveOwner)
            return Gdx.files.absolute(localFile.file().absolutePath)
        }

        synchronized(audioFileCache) {
            val cached = audioFileCache[path]
            if (cached != null && cached.exists() && cached.length() > 0L) {
                return Gdx.files.absolute(cached.absolutePath)
            }

            val file = publish(
                fileHandle,
                File(resolveAudioDir(appType, exclusiveOwner), buildCacheFileName(path)),
                path,
                exclusiveOwner
            )
            audioFileCache[path] = file
            CryptorDiagnostics.log("audio materialized: $path (${file.length()} bytes) -> ${file.absolutePath}")
            return Gdx.files.absolute(file.absolutePath)
        }
    }

    /** Materialize audio directly from its source stream in the writable LibGDX local area. */
    private fun materializeAudio(
        kind: String,
        path: String,
        source: FileHandle,
        exclusiveOwner: Boolean
    ): FileHandle {
        val normalizedPath = normalizePath(path)
        val cacheKey = materializedCacheKey(kind, normalizedPath)
        synchronized(materializedCache) {
            val cached = cachedMaterialization(cacheKey, null)
            if (cached != null) {
                return cached
            }

            val localFile = localCacheFile(kind, normalizedPath, exclusiveOwner)
            val published = publish(source, localFile.file(), path, exclusiveOwner)
            val publishedHandle = if (published == localFile.file()) localFile
                else Gdx.files.absolute(published.absolutePath)
            materializedCache[cacheKey] = publishedHandle
            return publishedHandle
        }
    }

    /** Streams decrypted bytes to a stage, then safely resolves rename conflicts. */
    private fun publish(
        source: FileHandle,
        target: File,
        path: String,
        exclusiveOwner: Boolean
    ): File = publish(
        source,
        target,
        path,
        exclusiveOwner,
        renameStageForTesting ?: { staging, destination -> staging.renameTo(destination) },
        deleteTargetForTesting ?: { targetFile -> targetFile.delete() }
    )

    /** Test seam injects ownership and filesystem operations without process-global state. */
    internal fun publishForTesting(
        source: FileHandle,
        target: File,
        path: String,
        exclusiveOwner: Boolean,
        renameStage: (File, File) -> Boolean = { staging, destination -> staging.renameTo(destination) },
        deleteTarget: (File) -> Boolean = { targetFile -> targetFile.delete() }
    ): File = publish(source, target, path, exclusiveOwner, renameStage, deleteTarget)

    private fun publish(
        source: FileHandle,
        target: File,
        path: String,
        exclusiveOwner: Boolean,
        renameStage: (File, File) -> Boolean,
        deleteTarget: (File) -> Boolean
    ): File {
        var partial: File? = null
        try {
            val targetParent = target.absoluteFile.parentFile
                ?: throw IOException("Could not resolve parent directory for decrypted audio target ${target.absolutePath}")
            val staging = if (exclusiveOwner) {
                File(targetParent, target.name + PART_SUFFIX)
            } else {
                File.createTempFile(target.name + ".", PART_SUFFIX, targetParent)
            }
            partial = staging
            val size = FileOutputStream(staging).use { output ->
                val copied = copyAudioTo(source, output)
                output.flush()
                output.fd.sync()
                copied
            }
            if (size == 0L) {
                throw GdxRuntimeException("Decrypted audio file is empty: $path")
            }
            if (staging.length() != size) {
                throw GdxRuntimeException(
                    "Audio size mismatch for $path (expected $size, got ${staging.length()})"
                )
            }

            if (!renameStage(staging, target)) {
                val targetMatches = if (target.isFile) filesHaveSameBytes(staging, target) else false
                if (targetMatches == true) return target

                if (targetMatches == false && target.isFile) {
                    // Recheck the pathname immediately before unlinking in case another writer won meanwhile.
                    val targetComparison = filesHaveSameBytes(staging, target)
                    if (targetComparison == true) return target
                    if (targetComparison == false && target.isFile) {
                        deleteTarget(target)
                        if (renameStage(staging, target)) return target
                    }
                }

                val alternateTarget = uniquePublishedSibling(target)
                if (renameStage(staging, alternateTarget)) return alternateTarget

                throw IOException(
                    "Could not publish decrypted audio for $path: stage=${staging.absolutePath} " +
                        "(${staging.length()} bytes), target=${target.absolutePath} " +
                        "(exists=${target.exists()}, size=${if (target.exists()) target.length() else "missing"}; " +
                        "expected $size bytes), alternate=${alternateTarget.absolutePath}"
                )
            }
            return target
        } catch (failure: IOException) {
            throw GdxRuntimeException("Could not materialize decrypted audio for $path", failure)
        } finally {
            partial?.let { if (it.exists()) it.delete() }
        }
    }

    private fun filesHaveSameBytes(first: File, second: File): Boolean? {
        if (!second.isFile || first.length() != second.length()) return false
        return try {
            FileInputStream(first).use { firstFile ->
                FileInputStream(second).use secondStream@ { secondFile ->
                    val firstInput = BufferedInputStream(firstFile)
                    val secondInput = BufferedInputStream(secondFile)
                    val firstBuffer = ByteArray(32 * 1024)
                    val secondBuffer = ByteArray(32 * 1024)
                    while (true) {
                        val firstCount = readChunk(firstInput, firstBuffer)
                        val secondCount = readChunk(secondInput, secondBuffer)
                        if (firstCount != secondCount) return@secondStream false
                        if (firstCount < 0) return@secondStream true
                        for (index in 0 until firstCount) {
                            if (firstBuffer[index] != secondBuffer[index]) return@secondStream false
                        }
                    }
                    @Suppress("UNREACHABLE_CODE")
                    false
                }
            }
        } catch (_: IOException) {
            null
        }
    }

    private fun readChunk(input: BufferedInputStream, buffer: ByteArray): Int {
        var count = 0
        while (count < buffer.size) {
            val read = input.read(buffer, count, buffer.size - count)
            if (read < 0) break
            if (read > 0) count += read
        }
        return if (count == 0) -1 else count
    }

    private fun uniquePublishedSibling(target: File): File {
        val name = target.name
        val extensionStart = name.lastIndexOf('.').takeIf { it > 0 }
        val base = if (extensionStart == null) name else name.substring(0, extensionStart)
        val extension = if (extensionStart == null) "" else name.substring(extensionStart)
        var candidate: File
        do {
            candidate = File(target.absoluteFile.parentFile, "$base.${UUID.randomUUID()}$extension")
        } while (candidate.exists())
        return candidate
    }

    private fun copyAudioTo(source: FileHandle, output: OutputStream): Long {
        val wrapped = source as? CryptorFilesWrapper.CryptorFileHandle
        if (wrapped != null) return wrapped.writeAudioTo(output)
        return source.read().use { input -> input.copyTo(output) }
    }

    /** Drops a materialized copy the backend rejected so the next call rebuilds it. */
    private fun invalidate(
        path: String,
        appType: Application.ApplicationType?,
        exclusiveOwner: Boolean
    ): Boolean {
        if (appType == Application.ApplicationType.iOS) {
            val cacheKey = materializedCacheKey("audio", path)
            synchronized(materializedCache) {
                val cached = materializedCache.remove(cacheKey)
                val deleted = if (exclusiveOwner) cached?.delete() ?: false else false
                CryptorDiagnostics.log("audio copy invalidated: $path (deleted=$deleted)")
            }
            return true
        }
        synchronized(audioFileCache) {
            val cached = audioFileCache.remove(path) ?: return false
            val deleted = if (exclusiveOwner) cached.delete() else false
            CryptorDiagnostics.log("audio copy invalidated: $path (deleted=$deleted)")
            return true
        }
    }

    private fun <T> createGuarded(fileHandle: FileHandle, create: (FileHandle) -> T): T {
        val appType = Gdx.app?.type
        val exclusiveOwner = exclusiveCacheOwnerOverrideForTesting
            ?: isExclusiveCacheOwner(appType)
        val handle = toAbsoluteTempHandle(fileHandle, appType, exclusiveOwner)
        return try {
            create(handle)
        } catch (failure: RuntimeException) {
            // A copy can be rejected after a storage-pressure eviction or a failed publish. Rebuild
            // it once from the still-readable source before the caller's own fallback takes over.
            if (!invalidate(fileHandle.path(), appType, exclusiveOwner)) throw failure
            try {
                create(toAbsoluteTempHandle(fileHandle, appType, exclusiveOwner))
            } catch (retry: RuntimeException) {
                retry.addSuppressed(failure)
                throw retry
            }
        }
    }
}
