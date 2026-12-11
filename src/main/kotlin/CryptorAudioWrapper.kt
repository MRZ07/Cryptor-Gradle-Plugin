import com.badlogic.gdx.Application
import com.badlogic.gdx.Audio
import com.badlogic.gdx.Gdx
import com.badlogic.gdx.audio.Music
import com.badlogic.gdx.audio.Sound
import com.badlogic.gdx.files.FileHandle
import com.badlogic.gdx.utils.GdxRuntimeException
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStream
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Wraps [Audio] so that [newSound] and [newMusic] work correctly when the
 * [FileHandle] originates from [CryptorFilesWrapper].
 *
 * ENABLED has been removed. The wrapper is always active when injected.
 * Non-encrypted audio files (CryptorFilesWrapper returns raw bytes when hasMagic=false)
 * are written to disk and played normally — no functional difference.
 *
 * On iOS, decrypted audio is cached in LibGDX's writable local area because bundle
 * resources are read-only. Android and iOS app cache roots are single-process; desktop
 * staging remains safe when multiple app instances share the temp directory.
 */
class CryptorAudioWrapper(private val delegate: Audio) : Audio by delegate {

    companion object {
        /**
         * Shared iOS cache owner and existing synchronization boundary. Cache-miss rechecks,
         * writes, publication, and invalidation use this monitor to preserve same-process
         * coordination without a second lock protocol; unrelated local materializations also
         * serialize, which remains an accepted tradeoff.
         */
        private val materializedCache = ConcurrentHashMap<String, FileHandle>()
        private val audioFileCache = ConcurrentHashMap<String, File>()
        private val cleanupDone = AtomicBoolean(false)

        /** Suffix for the reclaimable sandbox stage and unique desktop stages. */
        private const val PART_SUFFIX = ".part"

        /**
         * Android consumer apps have minSdk 24 and declare no android:process; Android app
         * storage and iOS local storage are therefore owned by one live process per app.
         * Desktop temp storage is shared across app instances, so never assume exclusive ownership.
         */
        internal fun isSingleProcessSandboxedPlatform(
            appType: Application.ApplicationType?
        ): Boolean = appType == Application.ApplicationType.Android || appType == Application.ApplicationType.iOS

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

        private fun cleanupOldLocalCaches(currentKeyHash: String) {
            if (cleanupDone.compareAndSet(false, true)) {
                val cacheRoot = Gdx.files.local("cryptor")
                if (cacheRoot.exists()) {
                    cleanupOldKeyCacheDirectories(cacheRoot.file(), currentKeyHash, Gdx.app?.type)
                }
            }
        }

        /** The desktop temp root is shared, so its sibling key directories may have live owners. */
        internal fun cleanupOldKeyCacheDirectories(
            parent: File,
            currentKeyHash: String,
            appType: Application.ApplicationType?
        ) {
            if (!isSingleProcessSandboxedPlatform(appType)) return
            parent.listFiles()?.forEach { sibling ->
                if (sibling.isDirectory && sibling.name != currentKeyHash) {
                    sibling.deleteRecursively()
                }
            }
        }

        private fun localCacheFile(kind: String, path: String): FileHandle {
            val normalizedPath = normalizePath(path)
            val currentKeyHash = keyHash()
            cleanupOldLocalCaches(currentKeyHash)
            val localFile = Gdx.files.local(
                "cryptor/$currentKeyHash/$kind/${buildCacheFileName(normalizedPath)}"
            )
            localFile.parent().mkdirs()
            return localFile
        }

        internal fun usesIOSLocalCache(): Boolean =
            Gdx.app?.type == Application.ApplicationType.iOS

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

        private fun resolveAudioDir(): File {
            val tmpDir = File(System.getProperty("java.io.tmpdir", "."))
            val baseDir = if (tmpDir.name == "cache" && tmpDir.parentFile != null)
                tmpDir.resolveSibling("files") else tmpDir
            val parentDir = File(baseDir, "cryptor_audio")
            val currentDir = File(parentDir, keyHash())
            if (cleanupDone.compareAndSet(false, true) && parentDir.exists()) {
                cleanupOldKeyCacheDirectories(parentDir, currentDir.name, Gdx.app?.type)
            }
            currentDir.mkdirs()
            return currentDir
        }

        /**
         * Materialize decrypted bytes in LibGDX's writable local area. iOS bundles are
         * read-only; audio backends and some native loaders need a real filesystem path.
         * The key-scoped directory prevents a cache from an older app key being reused.
         */
        internal fun materialize(kind: String, path: String, bytes: ByteArray): FileHandle {
            val normalizedPath = normalizePath(path)
            val cacheKey = materializedCacheKey(kind, normalizedPath)
            synchronized(materializedCache) {
                val cached = cachedMaterialization(cacheKey, bytes.size.toLong())
                if (cached != null) {
                    return cached
                }

                val localFile = localCacheFile(kind, normalizedPath)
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

    private fun toAbsoluteTempHandle(fileHandle: FileHandle): FileHandle {
        val path   = fileHandle.path()
        if (usesIOSLocalCache()) {
            val cacheKey = materializedCacheKey("audio", path)
            val cached = cachedMaterialization(cacheKey, null)
            if (cached != null) {
                return Gdx.files.absolute(cached.file().absolutePath)
            }

            val localFile = materializeAudio("audio", path, fileHandle)
            return Gdx.files.absolute(localFile.file().absolutePath)
        }

        synchronized(audioFileCache) {
            val cached = audioFileCache[path]
            if (cached != null && cached.exists() && cached.length() > 0L) {
                return Gdx.files.absolute(cached.absolutePath)
            }

            val file = publish(fileHandle, File(resolveAudioDir(), buildCacheFileName(path)), path)
            audioFileCache[path] = file
            CryptorDiagnostics.log("audio materialized: $path (${file.length()} bytes) -> ${file.absolutePath}")
            return Gdx.files.absolute(file.absolutePath)
        }
    }

    /** Materialize audio directly from its source stream in the writable LibGDX local area. */
    private fun materializeAudio(kind: String, path: String, source: FileHandle): FileHandle {
        val normalizedPath = normalizePath(path)
        val cacheKey = materializedCacheKey(kind, normalizedPath)
        synchronized(materializedCache) {
            val cached = cachedMaterialization(cacheKey, null)
            if (cached != null) {
                return cached
            }

            val localFile = localCacheFile(kind, normalizedPath)
            publish(source, localFile.file(), path)
            materializedCache[cacheKey] = localFile
            return localFile
        }
    }

    /**
     * Streams [source] to a sibling `.part` file and renames it into place. A backend never
     * observes a partially written published file. Android/iOS can reuse the fixed name because
     * their app cache is single-process; desktop uses a unique sibling for cross-instance safety.
     */
    private fun publish(
        source: FileHandle,
        target: File,
        path: String,
        appType: Application.ApplicationType?
    ): File = publish(source, target, path, appType) { staging, destination ->
        staging.renameTo(destination)
    }

    private fun publish(
        source: FileHandle,
        target: File,
        path: String,
        appType: Application.ApplicationType?,
        renameStage: (File, File) -> Boolean
    ): File {
        var partial: File? = null
        var renameFailure: IOException? = null
        try {
            val targetParent = target.absoluteFile.parentFile
                ?: throw IOException("Could not resolve parent directory for decrypted audio target ${target.absolutePath}")
            val staging = if (isSingleProcessSandboxedPlatform(appType)) {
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
                if (target.isFile && target.length() == size) return target

                val targetSize = if (target.exists()) target.length() else null
                val failure = IOException(
                    "Could not publish decrypted audio for $path: stage=${staging.absolutePath} " +
                        "(${staging.length()} bytes), target=${target.absolutePath} " +
                        "(exists=${target.exists()}, size=${targetSize ?: "missing"}; expected $size bytes)"
                )
                renameFailure = failure
                throw failure
            }
            return target
        } catch (failure: IOException) {
            if (failure === renameFailure) throw failure
            throw GdxRuntimeException("Could not materialize decrypted audio for $path", failure)
        } finally {
            partial?.let { if (it.exists()) it.delete() }
        }
    }

    private fun publish(source: FileHandle, target: File, path: String): File =
        publish(source, target, path, Gdx.app?.type)

    /** Test seam injects platform behavior without changing process-global state. */
    internal fun publishForTesting(
        source: FileHandle,
        target: File,
        path: String,
        appType: Application.ApplicationType?,
        renameStage: (File, File) -> Boolean = { staging, destination -> staging.renameTo(destination) }
    ): File = publish(source, target, path, appType, renameStage)

    private fun copyAudioTo(source: FileHandle, output: OutputStream): Long {
        val wrapped = source as? CryptorFilesWrapper.CryptorFileHandle
        if (wrapped != null) return wrapped.writeAudioTo(output)
        return source.read().use { input -> input.copyTo(output) }
    }

    /** Drops a materialized copy the backend rejected so the next call rebuilds it. */
    private fun invalidate(path: String): Boolean {
        if (usesIOSLocalCache()) {
            val cacheKey = materializedCacheKey("audio", path)
            synchronized(materializedCache) {
                val cached = materializedCache.remove(cacheKey)
                val deleted = cached?.delete() ?: false
                CryptorDiagnostics.log("audio copy invalidated: $path (deleted=$deleted)")
            }
            return true
        }
        synchronized(audioFileCache) {
            val cached = audioFileCache.remove(path) ?: return false
            val deleted = cached.delete()
            CryptorDiagnostics.log("audio copy invalidated: $path (deleted=$deleted)")
            return true
        }
    }

    private fun <T> createGuarded(fileHandle: FileHandle, create: (FileHandle) -> T): T {
        val handle = toAbsoluteTempHandle(fileHandle)
        return try {
            create(handle)
        } catch (failure: RuntimeException) {
            // A copy can be rejected after a storage-pressure eviction or a failed publish. Rebuild
            // it once from the still-readable source before the caller's own fallback takes over.
            if (!invalidate(fileHandle.path())) throw failure
            try {
                create(toAbsoluteTempHandle(fileHandle))
            } catch (retry: RuntimeException) {
                retry.addSuppressed(failure)
                throw retry
            }
        }
    }
}
