import com.badlogic.gdx.Application
import com.badlogic.gdx.Audio
import com.badlogic.gdx.Files
import com.badlogic.gdx.Gdx
import com.badlogic.gdx.audio.Music
import com.badlogic.gdx.files.FileHandle
import com.badlogic.gdx.utils.GdxRuntimeException
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.lang.reflect.Proxy
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class CryptorStagingPolicyTest {

    @Test
    fun sandboxedPlatformsOverwriteFixedPartAndRemoveItAfterPublish() {
        listOf(Application.ApplicationType.Android, Application.ApplicationType.iOS).forEach { appType ->
            val parent = tempRoot("cryptor-fixed-stage-${appType.name}")
            val target = File(parent, "track.mp3")
            val fixedPart = File(parent, "${target.name}.part")
            val bytes = byteArrayOf(9, 8, 7, 6)
            var observedTruncation = false
            val source = source("track.mp3", bytes) {
                observedTruncation = fixedPart.isFile && fixedPart.length() == 0L
            }

            try {
                assertTrue(parent.mkdirs())
                fixedPart.writeBytes(byteArrayOf(1, 2, 3, 4, 5))

                val published = createWrapper().publishForTesting(
                    source,
                    target,
                    "track.mp3",
                    exclusiveOwner = true
                )

                assertTrue(observedTruncation, "$appType must truncate the deterministic orphan before writing")
                assertEquals(target.absolutePath, published.absolutePath)
                assertContentEquals(bytes, target.readBytes())
                assertFalse(fixedPart.exists(), "$appType publish must leave no fixed .part file")
                assertTrue(findParts(parent).isEmpty())
            } finally {
                parent.deleteRecursively()
            }
        }
    }

    @Test
    fun desktopLeavesFixedPartUntouchedAndPublishesThroughRandomSibling() {
        val parent = tempRoot("cryptor-desktop-stage")
        val target = File(parent, "track.mp3")
        val fixedPart = File(parent, "${target.name}.part")
        val orphanBytes = byteArrayOf(1, 3, 3, 7)
        val bytes = byteArrayOf(2, 4, 6, 8)
        var observedRandomStage = false
        val source = source("track.mp3", bytes) {
            observedRandomStage = parent.listFiles().orEmpty().any {
                it != fixedPart && it.name.startsWith(target.name + ".") && it.name.endsWith(".part")
            }
        }

        try {
            assertTrue(parent.mkdirs())
            fixedPart.writeBytes(orphanBytes)

            createWrapper().publishForTesting(
                source,
                target,
                "track.mp3",
                exclusiveOwner = false
            )

            assertTrue(observedRandomStage, "desktop must use a unique temp sibling")
            assertContentEquals(orphanBytes, fixedPart.readBytes(), "unknown desktop staging must not be modified")
            assertContentEquals(bytes, target.readBytes())
            assertEquals(listOf(fixedPart), findParts(parent))
        } finally {
            parent.deleteRecursively()
        }
    }

    @Test
    fun failedSourceReadRemovesItsStage() {
        listOf(Application.ApplicationType.Android, Application.ApplicationType.Desktop).forEach { appType ->
            val parent = tempRoot("cryptor-stage-read-failure-${appType.name}")
            val target = File(parent, "failed.mp3")
            val source = object : FileHandle("failed.mp3", Files.FileType.Internal) {
                override fun read(): InputStream = object : InputStream() {
                    override fun read(): Int = throw IOException("source read failed")
                }
            }

            try {
                assertTrue(parent.mkdirs())
                val failure = assertFailsWith<GdxRuntimeException> {
                    createWrapper().publishForTesting(
                        source,
                        target,
                        "failed.mp3",
                        exclusiveOwner = appType == Application.ApplicationType.Android
                    )
                }

                assertTrue(failure.cause is IOException)
                assertFalse(target.exists())
                assertTrue(findParts(parent).isEmpty(), "$appType failure must remove its own stage")
            } finally {
                parent.deleteRecursively()
            }
        }
    }

    @Test
    fun desktopInvalidateKeepsSharedFinalAndRepublishesThroughPublish() {
        val root = tempRoot("cryptor-desktop-invalidate")
        val previousFiles = Gdx.files
        val previousApp = Gdx.app
        val previousTempDir = System.getProperty("java.io.tmpdir")
        val path = "music/invalidate-${System.nanoTime()}.mp3"
        val bytes = byteArrayOf(2, 4, 6, 8)
        var reads = 0
        var attempts = 0
        var publishedPath: String? = null
        var targetExistedBeforeRepublish = false
        var deleteCalls = 0
        val source = object : FileHandle(path, Files.FileType.Internal) {
            override fun path(): String = path
            override fun read(): InputStream {
                reads++
                if (reads == 2) {
                    targetExistedBeforeRepublish = File(requireNotNull(publishedPath)).isFile
                }
                return ByteArrayInputStream(bytes)
            }
        }
        val music = proxyOf(Music::class.java)
        val audio = Proxy.newProxyInstance(
            Audio::class.java.classLoader,
            arrayOf(Audio::class.java)
        ) { _, method, args ->
            if (method.name == "newMusic") {
                attempts++
                val handle = args!![0] as FileHandle
                if (attempts == 1) {
                    publishedPath = handle.path()
                    assertContentEquals(bytes, handle.readBytes())
                    throw GdxRuntimeException("decoder rejected first copy")
                }
                assertContentEquals(bytes, handle.readBytes())
                music
            } else {
                null
            }
        } as Audio

        try {
            assertTrue(root.mkdirs())
            System.setProperty("java.io.tmpdir", root.absolutePath)
            Gdx.files = filesProxy(root)
            Gdx.app = application(Application.ApplicationType.Desktop)
            val wrapper = CryptorAudioWrapper(audio).apply {
                exclusiveCacheOwnerOverrideForTesting = false
                renameStageForTesting = { staging, destination ->
                    if (destination.exists()) false else staging.renameTo(destination)
                }
                deleteTargetForTesting = { file ->
                    deleteCalls++
                    file.delete()
                }
            }

            wrapper.newMusic(source)

            val published = File(requireNotNull(publishedPath))
            assertEquals(2, attempts)
            assertEquals(2, reads, "desktop invalidation should remove only the map entry and republish")
            assertTrue(targetExistedBeforeRepublish, "desktop invalidation must not unlink the shared final")
            assertEquals(0, deleteCalls, "equal-byte collision resolution must not delete the shared target")
            assertContentEquals(bytes, published.readBytes())
            assertTrue(findParts(root).isEmpty())
        } finally {
            Gdx.files = previousFiles
            Gdx.app = previousApp
            restoreProperty("java.io.tmpdir", previousTempDir)
            root.deleteRecursively()
        }
    }

    @Test
    fun renameFailureIsWrappedAndKeepsDecoderErrorSuppressedViaPublicApi() {
        val root = tempRoot("cryptor-rename-public-failure")
        val previousFiles = Gdx.files
        val previousApp = Gdx.app
        val previousTempDir = System.getProperty("java.io.tmpdir")
        val path = "music/rename-failure-${System.nanoTime()}.mp3"
        val firstBytes = byteArrayOf(1, 2, 3, 4)
        val retryBytes = byteArrayOf(5, 6, 7, 8)
        val decoderFailure = GdxRuntimeException("decoder rejected first publication")
        var reads = 0
        var attempts = 0
        var publishedPath: String? = null
        val source = object : FileHandle(path, Files.FileType.Internal) {
            override fun path(): String = path
            override fun read(): InputStream = ByteArrayInputStream(
                if (++reads == 1) firstBytes else retryBytes
            )
        }
        val audio = Proxy.newProxyInstance(
            Audio::class.java.classLoader,
            arrayOf(Audio::class.java)
        ) { _, method, args ->
            if (method.name == "newMusic") {
                attempts++
                publishedPath = (args!![0] as FileHandle).path()
                throw decoderFailure
            }
            null
        } as Audio

        try {
            assertTrue(root.mkdirs())
            System.setProperty("java.io.tmpdir", root.absolutePath)
            Gdx.files = filesProxy(root)
            Gdx.app = application(Application.ApplicationType.Desktop)
            val wrapper = CryptorAudioWrapper(audio).apply {
                exclusiveCacheOwnerOverrideForTesting = false
                var renames = 0
                renameStageForTesting = { staging, destination ->
                    renames++
                    if (renames == 1) staging.renameTo(destination) else false
                }
                deleteTargetForTesting = { false }
            }

            val failure = assertFailsWith<GdxRuntimeException> {
                wrapper.newMusic(source)
            }

            assertTrue(failure.cause is IOException, "rename failure must remain available as the I/O cause")
            assertTrue(failure.suppressed.any { it === decoderFailure }, "retry failure must retain the decoder rejection")
            assertEquals(1, attempts, "second backend attempt should not run after stage publication fails")
            assertContentEquals(firstBytes, File(requireNotNull(publishedPath)).readBytes())
            assertTrue(findParts(root).isEmpty())
        } finally {
            Gdx.files = previousFiles
            Gdx.app = previousApp
            restoreProperty("java.io.tmpdir", previousTempDir)
            root.deleteRecursively()
        }
    }

    @Test
    fun renameFailureReusesExistingTargetOnlyWhenBytesAreEqual() {
        val parent = tempRoot("cryptor-stage-rename-existing")
        val target = File(parent, "track.mp3")
        val bytes = byteArrayOf(7, 7, 7, 7)
        var targetDeleteAttempted = false

        try {
            assertTrue(parent.mkdirs())
            target.writeBytes(bytes)

            val published = createWrapper().publishForTesting(
                source("track.mp3", bytes),
                target,
                "track.mp3",
                exclusiveOwner = true,
                renameStage = { staging, destination ->
                    if (destination.exists()) false else staging.renameTo(destination)
                },
                deleteTarget = { targetFile ->
                    targetDeleteAttempted = true
                    targetFile.delete()
                }
            )

            assertEquals(target.absolutePath, published.absolutePath)
            assertContentEquals(bytes, target.readBytes(), "the existing published target must remain intact")
            assertFalse(targetDeleteAttempted, "identical bytes must never cause the existing target to be deleted")
            assertTrue(findParts(parent).isEmpty(), "only the failed writer's stage should be removed")
        } finally {
            parent.deleteRecursively()
        }
    }

    @Test
    fun renameFailureReplacesDifferentTargetsOfEqualAndUnequalLength() {
        listOf(byteArrayOf(1, 2, 3, 4), byteArrayOf(1, 2)).forEachIndexed { index, oldBytes ->
            val parent = tempRoot("cryptor-stage-rename-different-$index")
            val target = File(parent, "track.mp3")
            val bytes = byteArrayOf(7, 8, 9, 10)
            var destinationWasDeleted = false

            try {
                assertTrue(parent.mkdirs())
                target.writeBytes(oldBytes)

                val published = createWrapper().publishForTesting(
                    source("track.mp3", bytes),
                    target,
                    "track.mp3",
                    exclusiveOwner = false,
                    renameStage = { staging, destination ->
                        if (destination.exists()) false else staging.renameTo(destination)
                    },
                    deleteTarget = { targetFile ->
                        destinationWasDeleted = targetFile.delete()
                        destinationWasDeleted
                    }
                )

                assertEquals(target.absolutePath, published.absolutePath)
                assertTrue(destinationWasDeleted, "different existing bytes should trigger target replacement")
                assertContentEquals(bytes, target.readBytes(), "new source bytes must replace stale bytes")
                assertTrue(findParts(parent).isEmpty())
            } finally {
                parent.deleteRecursively()
            }
        }
    }

    @Test
    fun undeletableDifferentTargetFallsBackToUniqueSiblingWithExtension() {
        val parent = tempRoot("cryptor-stage-rename-fallback")
        val target = File(parent, "track.mp3")
        val oldBytes = byteArrayOf(1, 2, 3)
        val newBytes = byteArrayOf(8, 9, 10, 11)

        try {
            assertTrue(parent.mkdirs())
            target.writeBytes(oldBytes)
            val published = createWrapper().publishForTesting(
                source("track.mp3", newBytes),
                target,
                "track.mp3",
                exclusiveOwner = false,
                renameStage = { staging, destination ->
                    if (destination.exists()) false else staging.renameTo(destination)
                },
                deleteTarget = { false }
            )

            assertFalse(published.absolutePath == target.absolutePath)
            assertTrue(published.name.startsWith("track."))
            assertTrue(published.name.endsWith(".mp3"), "fallback name must retain the backend extension")
            assertContentEquals(oldBytes, target.readBytes(), "an undeletable target must remain untouched")
            assertContentEquals(newBytes, published.readBytes(), "new bytes must be served from the unique sibling")
            assertTrue(findParts(parent).isEmpty())
        } finally {
            parent.deleteRecursively()
        }
    }

    @Test
    fun androidExclusiveOwnershipDependsOnReadableMainProcessCmdline() {
        fun commandLine(processName: String): ByteArray =
            processName.toByteArray(Charsets.UTF_8) + byteArrayOf(0)

        assertTrue(
            CryptorAudioWrapper.isExclusiveCacheOwner(Application.ApplicationType.Android) {
                commandLine("com.example.game")
            }
        )
        assertFalse(
            CryptorAudioWrapper.isExclusiveCacheOwner(Application.ApplicationType.Android) {
                commandLine("com.example.game:remote")
            }
        )
        assertFalse(
            CryptorAudioWrapper.isExclusiveCacheOwner(Application.ApplicationType.Android) { null },
            "unreadable cmdline must fail closed"
        )
        assertFalse(
            CryptorAudioWrapper.isExclusiveCacheOwner(Application.ApplicationType.Android) {
                throw IOException("proc unavailable")
            }
        )
        assertTrue(CryptorAudioWrapper.isExclusiveCacheOwner(Application.ApplicationType.iOS) { null })
        assertFalse(CryptorAudioWrapper.isExclusiveCacheOwner(Application.ApplicationType.Desktop) { commandLine("desktop") })
        assertFalse(CryptorAudioWrapper.isExclusiveCacheOwner(null) { commandLine("unknown") })
    }

    @Test
    fun nonExclusiveLoadDoesNotConsumeLaterKeyCacheSweep() {
        val parent = tempRoot("cryptor-key-cleanup-policy")
        val current = File(parent, "current")
        val otherKey = File(parent, "other-app-key")

        try {
            assertTrue(current.mkdirs())
            assertTrue(otherKey.mkdirs())
            File(otherKey, "live-cache").writeText("keep")

            val desktopExclusive = CryptorAudioWrapper.isExclusiveCacheOwner(
                Application.ApplicationType.Desktop
            ) { null }
            CryptorAudioWrapper.cleanupOldKeyCacheDirectories(parent, "current", desktopExclusive)
            assertTrue(otherKey.isDirectory, "desktop must not sweep another app's cache")

            val unknownExclusive = CryptorAudioWrapper.isExclusiveCacheOwner(null) { null }
            CryptorAudioWrapper.cleanupOldKeyCacheDirectories(parent, "current", unknownExclusive)
            assertTrue(otherKey.isDirectory, "unknown platform must not sweep another key")

            val mainProcessExclusive = CryptorAudioWrapper.isExclusiveCacheOwner(
                Application.ApplicationType.Android
            ) { "com.example.game\u0000".toByteArray(Charsets.UTF_8) }
            CryptorAudioWrapper.cleanupOldKeyCacheDirectories(parent, "current", mainProcessExclusive)

            assertTrue(current.isDirectory)
            assertFalse(otherKey.exists(), "exclusive main app process may reclaim its old key cache")
        } finally {
            parent.deleteRecursively()
        }
    }

    @Test
    fun androidLocalCacheRootMatchesExistingCacheSiblingLocation() {
        val androidTmpDir = File("/data/user/0/com.example.game/cache")
        val androidFilesDir = File("/data/user/0/com.example.game/files")
        val oldLocation = File(androidTmpDir.resolveSibling("files"), "cryptor_audio")
        val libGdxLocalLocation = File(androidFilesDir, "cryptor_audio")

        val selected = CryptorAudioWrapper.resolveAudioCacheParent(
            Application.ApplicationType.Android,
            androidTmpDir,
            libGdxLocalLocation
        )
        val desktopTmpDir = File("/tmp/cryptor-desktop-cache")
        val desktopSelected = CryptorAudioWrapper.resolveAudioCacheParent(
            Application.ApplicationType.Desktop,
            desktopTmpDir,
            null
        )

        assertEquals(oldLocation.absolutePath, libGdxLocalLocation.absolutePath)
        assertEquals(oldLocation.absolutePath, selected.absolutePath)
        assertEquals(File(desktopTmpDir, "cryptor_audio").absolutePath, desktopSelected.absolutePath)
    }

    private fun source(path: String, bytes: ByteArray, onRead: () -> Unit = {}): FileHandle =
        object : FileHandle(path, Files.FileType.Internal) {
            override fun read(): InputStream {
                onRead()
                return ByteArrayInputStream(bytes)
            }
        }

    private fun createWrapper(): CryptorAudioWrapper = CryptorAudioWrapper(
        Proxy.newProxyInstance(
            Audio::class.java.classLoader,
            arrayOf(Audio::class.java)
        ) { _, _, _ -> null } as Audio
    )

    private fun filesProxy(root: File): Files = Proxy.newProxyInstance(
        Files::class.java.classLoader,
        arrayOf(Files::class.java)
    ) { _, method, args ->
        when (method.name) {
            "absolute" -> FileHandle(File(args!![0] as String))
            "local" -> FileHandle(File(root, args!![0] as String))
            else -> throw UnsupportedOperationException("Unexpected Files call: ${method.name}")
        }
    } as Files

    private fun application(type: Application.ApplicationType): Application = Proxy.newProxyInstance(
        Application::class.java.classLoader,
        arrayOf(Application::class.java)
    ) { _, method, _ -> if (method.name == "getType") type else null } as Application

    private fun <T> proxyOf(type: Class<T>): T =
        Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, _, _ -> null } as T

    private fun findParts(root: File): List<File> = root.listFiles().orEmpty().flatMap { file ->
        when {
            file.isDirectory -> findParts(file)
            file.name.endsWith(".part") -> listOf(file)
            else -> emptyList()
        }
    }

    private fun tempRoot(prefix: String): File = File(
        System.getProperty("java.io.tmpdir"),
        "$prefix-${System.nanoTime()}"
    )

    private fun restoreProperty(name: String, previous: String?) {
        if (previous == null) System.clearProperty(name) else System.setProperty(name, previous)
    }
}
