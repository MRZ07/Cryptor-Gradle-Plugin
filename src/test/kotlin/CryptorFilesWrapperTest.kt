import com.badlogic.gdx.Application
import com.badlogic.gdx.Audio
import com.badlogic.gdx.Files
import com.badlogic.gdx.Gdx
import com.badlogic.gdx.audio.Music
import com.badlogic.gdx.audio.Sound
import com.badlogic.gdx.files.FileHandle
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.lang.reflect.Proxy
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertEquals
import kotlin.test.assertSame
import kotlin.test.assertTrue

class CryptorFilesWrapperTest {

    @Test
    fun audioMaterializationStreamsEncryptedAndPlaintextFilesWithoutReadBytes() {
        val root = tempRoot("cryptor-audio-stream")
        val previousFiles = Gdx.files
        val previousApp = Gdx.app
        val previousTempDir = System.getProperty("java.io.tmpdir")
        val plainBytes = ByteArray(128) { (it * 17).toByte() }
        val masterKey = ByteArray(16)
        val encryptedPath = "music/stream-${System.nanoTime()}.mp3"
        val plaintextPath = "music/plain-${System.nanoTime()}.mp3"
        val encrypted = AesFileEncryptor.encrypt(plainBytes, masterKey, encryptedPath)
        val rawPlaintext = byteArrayOf(0x10, 0x20, 0x30, 0x40)
        val sources = mapOf(
            encryptedPath to StreamingOnlyInternalFileHandle(encryptedPath, encrypted),
            plaintextPath to StreamingOnlyInternalFileHandle(plaintextPath, rawPlaintext)
        )
        val expected = mapOf(encryptedPath to plainBytes, plaintextPath to rawPlaintext)
        val expectedByCall = listOf(plainBytes, rawPlaintext)
        var audioCall = 0
        val files = proxy<Files>(Files::class.java) { method, args ->
            when (method.name) {
                "internal" -> sources.getValue(args!![0] as String)
                "absolute" -> FileHandle(File(args!![0] as String))
                else -> throw UnsupportedOperationException("Unexpected Files call: ${method.name}")
            }
        }
        val audio = proxy<Audio>(Audio::class.java) { method, args ->
            if (method.name == "newMusic") {
                val handle = args!![0] as FileHandle
                assertContentEquals(expectedByCall[audioCall++], handle.readBytes())
                proxy<Music>(Music::class.java) { _, _ -> null }
            } else {
                null
            }
        }
        val published = mutableListOf<File>()

        try {
            root.mkdirs()
            System.setProperty("java.io.tmpdir", root.absolutePath)
            Gdx.files = files
            Gdx.app = null
            val wrapper = CryptorAudioWrapper(audio)
            for (path in expected.keys) {
                wrapper.newMusic(CryptorFilesWrapper(files).internal(path))
                val cache = File(
                    File(root, "cryptor_audio"),
                    AesFileEncryptor.deriveMagic(masterKey)
                        .joinToString("") { "%02x".format(it) }
                )
                published += File(
                    cache,
                    CryptorAudioWrapper.buildContentAddressedCacheFileName(
                        path,
                        MessageDigest.getInstance("SHA-256").digest(expected.getValue(path))
                    )
                )
            }

            sources.values.forEach { assertEquals(0, it.readBytesCalls) }
            published.forEach { file ->
                assertTrue(file.isFile, "audio cache file was not published: $file")
                assertTrue(
                    file.parentFile.listFiles().orEmpty().none { it.name.endsWith(".part") },
                    "audio staging file was not cleaned: $file"
                )
            }
        } finally {
            published.forEach { it.delete() }
            Gdx.files = previousFiles
            Gdx.app = previousApp
            restoreProperty("java.io.tmpdir", previousTempDir)
            root.deleteRecursively()
        }
    }

    @Test
    fun largeAudioMaterializationStreamsInAConstrainedJvm() {
        val root = tempRoot("cryptor-audio-heap")
        val audioPath = "music/level/showdown.mp3"
        val plainBytes = ByteArray(4_835_854) { (it * 37).toByte() }
        val expectedHash = MessageDigest.getInstance("SHA-256")
            .digest(plainBytes)
            .joinToString("") { "%02x".format(it) }
        val encryptedFile = File(root, "showdown.encrypted")

        try {
            root.mkdirs()
            encryptedFile.writeBytes(AesFileEncryptor.encrypt(plainBytes, ByteArray(16), audioPath))
            val classpath = runtimeClasspath()
            val tempDir = File(root, "runtime-tmp")
            val outputFile = File(root, "child.log")
            val java = File(System.getProperty("java.home"), "bin/java")
            tempDir.mkdirs()
            val process = ProcessBuilder(
                java.absolutePath,
                "-Xmx24m",
                "-Djava.io.tmpdir=${tempDir.absolutePath}",
                "-cp",
                classpath,
                "CryptorAudioHeapProbe",
                encryptedFile.absolutePath,
                audioPath,
                plainBytes.size.toString(),
                expectedHash
            ).redirectErrorStream(true).redirectOutput(outputFile).start()
            val completed = process.waitFor(90, TimeUnit.SECONDS)
            if (!completed) {
                process.destroyForcibly().waitFor()
                throw AssertionError("constrained audio materialization exceeded 90 seconds")
            }
            val output = outputFile.readText()
            val exitCode = process.exitValue()

            assertEquals(0, exitCode, "constrained audio materialization failed:\n$output")
            assertTrue(
                output.contains("AUDIO_HEAP_PROBE_OK bytes=${plainBytes.size} sha256=$expectedHash"),
                "constrained child did not verify the materialized audio:\n$output"
            )
            assertTrue(output.contains("maxHeapBytes="), "child heap limit was not reported:\n$output")
            assertTrue(output.contains("pressureBytes=8388608"), "child pressure was not retained:\n$output")
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun audioMaterializationRejectsTruncatedAndPaddedEncryptedFilesAndCleansStagingFiles() {
        val root = tempRoot("cryptor-audio-corrupt-stream")
        val previousFiles = Gdx.files
        val previousApp = Gdx.app
        val previousTempDir = System.getProperty("java.io.tmpdir")
        val masterKey = ByteArray(16)
        val plainBytes = ByteArray(64) { it.toByte() }
        val paths = listOf(
            "music/truncated-${System.nanoTime()}.mp3",
            "music/padded-${System.nanoTime()}.mp3"
        )
        val encrypted = paths.map { AesFileEncryptor.encrypt(plainBytes, masterKey, it) }
        val inputs = listOf(encrypted[0].copyOf(encrypted[0].size - 3), encrypted[1] + byteArrayOf(1, 2))
        val sources = paths.zip(inputs).associate { (path, bytes) ->
            path to StreamingOnlyInternalFileHandle(path, bytes)
        }
        val files = proxy<Files>(Files::class.java) { method, args ->
            when (method.name) {
                "internal" -> sources.getValue(args!![0] as String)
                "absolute" -> FileHandle(File(args!![0] as String))
                else -> throw UnsupportedOperationException("Unexpected Files call: ${method.name}")
            }
        }
        val audio = proxy<Audio>(Audio::class.java) { _, _ ->
            throw AssertionError("corrupt audio must not reach the backend")
        }
        val cache = File(
            File(root, "cryptor_audio"),
            AesFileEncryptor.deriveMagic(masterKey).joinToString("") { "%02x".format(it) }
        )

        try {
            root.mkdirs()
            System.setProperty("java.io.tmpdir", root.absolutePath)
            Gdx.files = files
            Gdx.app = null
            val wrapper = CryptorAudioWrapper(audio)
            paths.forEach { path ->
                assertFailsWith<AesFileEncryptor.AssetCorruptionException> {
                    wrapper.newMusic(CryptorFilesWrapper(files).internal(path))
                }
                val target = File(cache, CryptorAudioWrapper.buildCacheFileName(path))
                assertTrue(!target.exists(), "corrupt audio must not be published: $target")
                assertTrue(
                    cache.listFiles().orEmpty().none { it.name.endsWith(".part") },
                    "corrupt audio staging file was not cleaned: $target"
                )
            }
            sources.values.forEach { assertEquals(0, it.readBytesCalls) }
        } finally {
            Gdx.files = previousFiles
            Gdx.app = previousApp
            restoreProperty("java.io.tmpdir", previousTempDir)
            root.deleteRecursively()
        }
    }

    @Test
    fun encryptedInternalFileAndAudioUseWritableIosLocalFiles() {
        val root = tempRoot("cryptor-ios-wrapper")
        val previousFiles = Gdx.files
        val previousApp = Gdx.app
        val plainBytes = byteArrayOf(11, 22, 33, 44, 55)
        val masterKey = ByteArray(16)
        val assetPath = "images/${System.nanoTime()}.png"
        val tmxPath = "map/level/${System.nanoTime()}.tmx"
        val audioPath = "sounds/${System.nanoTime()}.mp3"
        val musicPath = "music/${System.nanoTime()}.mp3"
        var receivedSoundFile: FileHandle? = null
        var receivedMusicFile: FileHandle? = null
        val sound = proxy<Sound>(Sound::class.java) { _, _ -> null }
        val music = proxy<Music>(Music::class.java) { _, _ -> null }
        val audio = proxy<Audio>(Audio::class.java) { method, args ->
            when (method.name) {
                "newSound" -> {
                    receivedSoundFile = args!![0] as FileHandle
                    sound
                }
                "newMusic" -> {
                    receivedMusicFile = args!![0] as FileHandle
                    music
                }
                else -> null
            }
        }
        val tmxBytes = "<map version=\"1.0\"/>".toByteArray(Charsets.UTF_8)
        val encryptedAssets = mapOf(
            assetPath to AesFileEncryptor.encrypt(plainBytes, masterKey, assetPath),
            tmxPath to AesFileEncryptor.encrypt(tmxBytes, masterKey, tmxPath),
            audioPath to AesFileEncryptor.encrypt(plainBytes, masterKey, audioPath),
            musicPath to AesFileEncryptor.encrypt(plainBytes, masterKey, musicPath)
        )
        val sourceFiles = mutableMapOf<String, MemoryInternalFileHandle>()
        val files = proxy<Files>(Files::class.java) { method, args ->
            when (method.name) {
                "internal" -> sourceFiles.getOrPut(args!![0] as String) {
                    MemoryInternalFileHandle(
                        args[0] as String,
                        encryptedAssets.getValue(args[0] as String),
                        File(root, "bundle/${args[0]}")
                    )
                }
                "local" -> FileHandle(File(root, args!![0] as String))
                "absolute" -> FileHandle(File(args!![0] as String))
                else -> throw UnsupportedOperationException("Unexpected Files call: ${method.name}")
            }
        }

        try {
            root.mkdirs()
            Gdx.files = files
            Gdx.app = application(Application.ApplicationType.iOS)

            val wrappedFiles = CryptorFilesWrapper(files)
            val fileHandle = wrappedFiles.internal(assetPath)
            assertContentEquals(plainBytes, fileHandle.readBytes())
            val decryptedFile = fileHandle.file()
            assertTrue(decryptedFile.absolutePath.startsWith(root.absolutePath))
            assertContentEquals(plainBytes, decryptedFile.readBytes())
            assertTrue(sourceFiles.getValue(assetPath).readCount > 0)
            assertContentEquals(tmxBytes, wrappedFiles.internal(tmxPath).readBytes())

            val audioWrapper = CryptorAudioWrapper(audio)
            audioWrapper.newSound(wrappedFiles.internal(audioPath))
            val audioFile = requireNotNull(receivedSoundFile).file()
            assertTrue(audioFile.absolutePath.startsWith(root.absolutePath))
            assertContentEquals(plainBytes, audioFile.readBytes())

            audioWrapper.newMusic(wrappedFiles.internal(musicPath))
            val musicFile = requireNotNull(receivedMusicFile).file()
            assertTrue(musicFile.absolutePath.startsWith(root.absolutePath))
            assertContentEquals(plainBytes, musicFile.readBytes())
        } finally {
            Gdx.files = previousFiles
            Gdx.app = previousApp
            root.deleteRecursively()
        }
    }

    @Test
    fun nonIosFileReturnsDelegatePathWithoutReadingAssetBytes() {
        val root = tempRoot("cryptor-non-ios-wrapper")
        val previousApp = Gdx.app
        val backingFile = File(root, "internal/sprite.png")
        val source = MemoryInternalFileHandle("sprite.png", byteArrayOf(1, 2, 3), backingFile)
        val files = proxy<Files>(Files::class.java) { method, _ ->
            if (method.name == "internal") source else null
        }

        try {
            Gdx.app = application(Application.ApplicationType.Android)
            val result = CryptorFilesWrapper(files).internal("sprite.png").file()

            assertSame(backingFile, result)
            assertEquals(0, source.readCount)
        } finally {
            Gdx.app = previousApp
            root.deleteRecursively()
        }
    }

    @Test
    fun iosFileMaterializesAnEmptyEncryptedNonAudioAsset() {
        val root = tempRoot("cryptor-ios-empty-asset")
        val previousFiles = Gdx.files
        val previousApp = Gdx.app
        val path = "assets/empty-${System.nanoTime()}.bin"
        val source = MemoryInternalFileHandle(
            path,
            AesFileEncryptor.encrypt(byteArrayOf(), ByteArray(16), path),
            File(root, "bundle/$path")
        )
        val files = proxy<Files>(Files::class.java) { method, args ->
            when (method.name) {
                "internal" -> source
                "local" -> FileHandle(File(root, args!![0] as String))
                "absolute" -> FileHandle(File(args!![0] as String))
                else -> throw UnsupportedOperationException("Unexpected Files call: ${method.name}")
            }
        }

        try {
            assertTrue(root.mkdirs())
            Gdx.files = files
            Gdx.app = application(Application.ApplicationType.iOS)

            val decryptedFile = CryptorFilesWrapper(files).internal(path).file()

            assertTrue(decryptedFile.isFile)
            assertEquals(0L, decryptedFile.length(), "empty encrypted assets remain valid non-audio files")
            assertTrue(source.readCount > 0)
        } finally {
            Gdx.files = previousFiles
            Gdx.app = previousApp
            root.deleteRecursively()
        }
    }

    @Test
    fun truncatedEncryptedAssetIsReportedInsteadOfDecrypted() {
        val root = tempRoot("cryptor-truncated")
        val previousApp = Gdx.app
        val masterKey = ByteArray(16)
        val assetPath = "hud/Coin_Icon.png"
        val plainBytes = ByteArray(64) { it.toByte() }
        val encrypted = AesFileEncryptor.encrypt(plainBytes, masterKey, assetPath)
        val truncated = encrypted.copyOf(encrypted.size - 8)
        val source = MemoryInternalFileHandle(assetPath, truncated, File(root, "bundle/$assetPath"))
        val files = proxy<Files>(Files::class.java) { method, _ ->
            if (method.name == "internal") source else null
        }

        try {
            Gdx.app = application(Application.ApplicationType.Android)
            val failure = assertFailsWith<AesFileEncryptor.AssetCorruptionException> {
                CryptorFilesWrapper(files).internal(assetPath).readBytes()
            }
            assertTrue(
                failure.message!!.contains(assetPath) && failure.message!!.contains("${plainBytes.size}"),
                "the message must name the asset and both sizes: ${failure.message}"
            )
        } finally {
            Gdx.app = previousApp
            root.deleteRecursively()
        }
    }

    @Test
    fun magicPrefixedAssetShorterThanHeaderIsReportedByWrapper() {
        val root = tempRoot("cryptor-short-magic")
        val previousApp = Gdx.app
        val masterKey = ByteArray(16)
        val assetPath = "images/short.png"
        val truncated = AesFileEncryptor.deriveMagic(masterKey) + ByteArray(7)
        val source = MemoryInternalFileHandle(assetPath, truncated, File(root, "bundle/$assetPath"))
        val files = proxy<Files>(Files::class.java) { method, _ ->
            if (method.name == "internal") source else null
        }

        try {
            Gdx.app = application(Application.ApplicationType.Android)
            val failure = assertFailsWith<AesFileEncryptor.AssetCorruptionException> {
                CryptorFilesWrapper(files).internal(assetPath).readBytes()
            }
            assertTrue(failure.message!!.contains(assetPath))
            assertTrue(failure.message!!.contains("${truncated.size} bytes"))
        } finally {
            Gdx.app = previousApp
            root.deleteRecursively()
        }
    }

    @Test
    fun paddedEncryptedAssetIsReportedInsteadOfDecrypted() {
        val root = tempRoot("cryptor-padded")
        val previousApp = Gdx.app
        val masterKey = ByteArray(16)
        val assetPath = "music/level.mp3"
        val encrypted = AesFileEncryptor.encrypt(ByteArray(32), masterKey, assetPath)
        val padded = encrypted + ByteArray(4)
        val source = MemoryInternalFileHandle(assetPath, padded, File(root, "bundle/$assetPath"))
        val files = proxy<Files>(Files::class.java) { method, _ ->
            if (method.name == "internal") source else null
        }

        try {
            Gdx.app = application(Application.ApplicationType.Android)
            assertFailsWith<AesFileEncryptor.AssetCorruptionException> {
                CryptorFilesWrapper(files).internal(assetPath).readBytes()
            }
        } finally {
            Gdx.app = previousApp
            root.deleteRecursively()
        }
    }

    private fun tempRoot(prefix: String): File = File(
        System.getProperty("java.io.tmpdir"),
        "$prefix-${System.nanoTime()}"
    )

    private fun runtimeClasspath(): String {
        val current = System.getProperty("java.class.path")
            .orEmpty()
            .split(File.pathSeparator)
            .filter { it.isNotBlank() }
        val classes = listOf(
            CryptorFilesWrapperTest::class.java,
            CryptorAudioHeapProbe::class.java,
            CryptorAudioWrapper::class.java,
            CryptorFilesWrapper::class.java,
            FileHandle::class.java,
            kotlin.Unit::class.java
        ).mapNotNull { type ->
            type.protectionDomain.codeSource?.location?.toURI()?.let { File(it).absolutePath }
        }
        return (current + classes).distinct().joinToString(File.pathSeparator)
    }

    private fun restoreProperty(name: String, previous: String?) {
        if (previous == null) System.clearProperty(name) else System.setProperty(name, previous)
    }

    private fun application(type: Application.ApplicationType): Application =
        proxy(Application::class.java) { method, _ ->
            if (method.name == "getType") type else defaultValue(method.returnType)
        }

    @Suppress("UNCHECKED_CAST")
    private fun <T> proxy(
        type: Class<T>,
        handler: (java.lang.reflect.Method, Array<out Any?>?) -> Any?
    ): T = Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, method, args ->
        handler(method, args)
    } as T

    private fun defaultValue(type: Class<*>): Any? = when (type) {
        java.lang.Boolean.TYPE -> false
        java.lang.Integer.TYPE -> 0
        java.lang.Long.TYPE -> 0L
        java.lang.Float.TYPE -> 0f
        java.lang.Double.TYPE -> 0.0
        java.lang.Short.TYPE -> 0.toShort()
        java.lang.Byte.TYPE -> 0.toByte()
        java.lang.Character.TYPE -> 0.toChar()
        else -> null
    }

    private class MemoryInternalFileHandle(
        private val assetPath: String,
        private val bytes: ByteArray,
        private val backingFile: File
    ) : FileHandle(assetPath, Files.FileType.Internal) {
        var readCount = 0

        override fun path(): String = assetPath
        override fun read(): InputStream {
            readCount++
            return ByteArrayInputStream(bytes)
        }
        override fun readBytes(): ByteArray {
            readCount++
            return bytes.copyOf()
        }
        override fun exists(): Boolean = true
        override fun file(): File = backingFile
    }

    private class StreamingOnlyInternalFileHandle(
        private val assetPath: String,
        private val bytes: ByteArray
    ) : FileHandle(assetPath, Files.FileType.Internal) {
        var readBytesCalls = 0

        override fun path(): String = assetPath
        override fun read(): InputStream = ByteArrayInputStream(bytes)
        override fun readBytes(): ByteArray {
            readBytesCalls++
            throw UnsupportedOperationException("audio source must be consumed as a stream")
        }
        override fun exists(): Boolean = true
    }
}

object CryptorAudioHeapProbe {
    private const val HEAP_LIMIT_BYTES = 24 * 1024 * 1024
    private const val PRESSURE_BYTES = 8 * 1024 * 1024
    private var retainedPressure: ByteArray? = null

    @JvmStatic
    fun main(args: Array<String>) {
        val encryptedFile = File(args[0])
        val assetPath = args[1]
        val expectedSize = args[2].toLong()
        val expectedHash = args[3]
        val source = StreamingFileInternalFileHandle(assetPath, encryptedFile)
        val files = Proxy.newProxyInstance(
            Files::class.java.classLoader,
            arrayOf(Files::class.java)
        ) { _, method, callArgs ->
            when (method.name) {
                "internal" -> source
                "absolute" -> FileHandle(File(callArgs!![0] as String))
                else -> throw UnsupportedOperationException("Unexpected Files call: ${method.name}")
            }
        } as Files
        val audio = Proxy.newProxyInstance(
            Audio::class.java.classLoader,
            arrayOf(Audio::class.java)
        ) { _, method, callArgs ->
            if (method.name == "newMusic") {
                val handle = callArgs!![0] as FileHandle
                val digest = MessageDigest.getInstance("SHA-256")
                var size = 0L
                handle.read().use { input ->
                    val buffer = ByteArray(32 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        if (count > 0) {
                            digest.update(buffer, 0, count)
                            size += count
                        }
                    }
                }
                val actualHash = digest.digest().joinToString("") { "%02x".format(it) }
                check(size == expectedSize) { "expected $expectedSize audio bytes, got $size" }
                check(actualHash == expectedHash) { "materialized audio checksum mismatch" }
                Proxy.newProxyInstance(Music::class.java.classLoader, arrayOf(Music::class.java)) { _, _, _ -> null }
            } else {
                null
            }
        } as Audio

        Gdx.files = files
        Gdx.app = null
        AesFileEncryptor.encrypt(ByteArray(16), ByteArray(16), "heap-probe/warmup")
        retainedPressure = ByteArray(PRESSURE_BYTES) { (it * 31 + 7).toByte() }
        val maxHeapBytes = Runtime.getRuntime().maxMemory()
        check(maxHeapBytes <= HEAP_LIMIT_BYTES.toLong()) {
            "expected child heap <= $HEAP_LIMIT_BYTES bytes, got $maxHeapBytes"
        }
        CryptorAudioWrapper(audio).newMusic(CryptorFilesWrapper(files).internal(assetPath))
        val pressure = requireNotNull(retainedPressure)
        check(pressure.size == PRESSURE_BYTES && pressure.last() == (pressure.lastIndex * 31 + 7).toByte()) {
            "deterministic pressure buffer was not retained"
        }
        println(
            "AUDIO_HEAP_PROBE_OK bytes=$expectedSize sha256=$expectedHash " +
                "maxHeapBytes=$maxHeapBytes pressureBytes=${pressure.size}"
        )
    }

    private class StreamingFileInternalFileHandle(
        private val assetPath: String,
        private val encryptedFile: File
    ) : FileHandle(assetPath, Files.FileType.Internal) {
        override fun path(): String = assetPath
        override fun read(): InputStream = FileInputStream(encryptedFile)
        override fun readBytes(): ByteArray = encryptedFile.readBytes()
        override fun exists(): Boolean = true
    }
}
