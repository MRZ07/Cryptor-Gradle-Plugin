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
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class CryptorStagingPolicyTest {

    @Test
    fun sandboxedPlatformsOverwriteFixedStageAndPublishContentAddressedFinal() {
        listOf(Application.ApplicationType.Android, Application.ApplicationType.iOS).forEach { appType ->
            val parent = tempRoot("cryptor-fixed-stage-${appType.name}")
            val path = "track.mp3"
            val baseTarget = File(parent, CryptorAudioWrapper.buildCacheFileName(path))
            val fixedPart = File(parent, "${baseTarget.name}.part")
            val bytes = byteArrayOf(9, 8, 7, 6)
            var observedTruncation = false
            val source = source(path, bytes) {
                observedTruncation = fixedPart.isFile && fixedPart.length() == 0L
            }

            try {
                assertTrue(parent.mkdirs())
                fixedPart.writeBytes(byteArrayOf(1, 2, 3, 4, 5))

                val published = createWrapper().publishForTesting(
                    source,
                    baseTarget,
                    path,
                    exclusiveOwner = true
                )

                assertTrue(observedTruncation, "$appType must truncate its deterministic stage before writing")
                assertEquals(expectedFinal(parent, path, bytes).absolutePath, published.absolutePath)
                assertContentEquals(bytes, published.readBytes())
                assertFalse(fixedPart.exists(), "$appType publish must leave no fixed stage")
                assertTrue(findParts(parent).isEmpty())
            } finally {
                parent.deleteRecursively()
            }
        }
    }

    @Test
    fun desktopUsesRandomStageAndDoesNotTouchFixedStage() {
        val parent = tempRoot("cryptor-desktop-stage")
        val path = "track.mp3"
        val baseTarget = File(parent, CryptorAudioWrapper.buildCacheFileName(path))
        val fixedPart = File(parent, "${baseTarget.name}.part")
        val orphanBytes = byteArrayOf(1, 3, 3, 7)
        val bytes = byteArrayOf(2, 4, 6, 8)
        var observedRandomStage = false
        val source = source(path, bytes) {
            observedRandomStage = parent.listFiles().orEmpty().any {
                it != fixedPart && it.name.startsWith(baseTarget.name + ".") && it.name.endsWith(".part")
            }
        }

        try {
            assertTrue(parent.mkdirs())
            fixedPart.writeBytes(orphanBytes)

            val published = createWrapper().publishForTesting(
                source,
                baseTarget,
                path,
                exclusiveOwner = false
            )

            assertTrue(observedRandomStage, "desktop must use a unique temp sibling")
            assertContentEquals(orphanBytes, fixedPart.readBytes(), "unknown desktop stage must not be modified")
            assertEquals(expectedFinal(parent, path, bytes).absolutePath, published.absolutePath)
            assertContentEquals(bytes, published.readBytes())
            assertEquals(listOf(fixedPart), findParts(parent))
        } finally {
            parent.deleteRecursively()
        }
    }

    @Test
    fun failedSourceReadRemovesOnlyItsStage() {
        listOf(true, false).forEach { exclusiveOwner ->
            val parent = tempRoot("cryptor-stage-read-failure-$exclusiveOwner")
            val path = "failed.mp3"
            val baseTarget = File(parent, CryptorAudioWrapper.buildCacheFileName(path))
            val source = object : FileHandle(path, Files.FileType.Internal) {
                override fun read(): InputStream = object : InputStream() {
                    override fun read(): Int = throw IOException("source read failed")
                }
            }

            try {
                assertTrue(parent.mkdirs())
                val failure = assertFailsWith<GdxRuntimeException> {
                    createWrapper().publishForTesting(source, baseTarget, path, exclusiveOwner)
                }

                assertTrue(failure.cause is IOException)
                assertFalse(expectedFinal(parent, path, byteArrayOf(0)).exists())
                assertTrue(findParts(parent).isEmpty(), "failed publication must remove only its own stage")
            } finally {
                parent.deleteRecursively()
            }
        }
    }

    @Test
    fun sameContentAddressedFinalIsReusedWithoutDeletion() {
        val parent = tempRoot("cryptor-content-reuse")
        val path = "music/reuse.mp3"
        val bytes = byteArrayOf(7, 7, 7, 7)
        val baseTarget = File(parent, CryptorAudioWrapper.buildCacheFileName(path))
        val finalTarget = expectedFinal(parent, path, bytes)
        var renameCalls = 0

        try {
            assertTrue(parent.mkdirs())
            finalTarget.writeBytes(bytes)

            val published = createWrapper().publishForTesting(
                source(path, bytes),
                baseTarget,
                path,
                exclusiveOwner = false,
                renameStage = { _, _ -> renameCalls++; false }
            )

            assertEquals(finalTarget.absolutePath, published.absolutePath)
            assertEquals(0, renameCalls, "an existing same-name, same-length final must be reused")
            assertContentEquals(bytes, finalTarget.readBytes())
            assertTrue(findParts(parent).isEmpty())
        } finally {
            parent.deleteRecursively()
        }
    }

    @Test
    fun damagedSameNameFinalUsesOneDeterministicRecoveryFileForDesktop() {
        val parent = tempRoot("cryptor-content-size-conflict")
        val path = "music/size-conflict.mp3"
        val bytes = byteArrayOf(21, 22, 23, 24)
        val baseTarget = File(parent, CryptorAudioWrapper.buildCacheFileName(path))
        val finalTarget = expectedFinal(parent, path, bytes)
        val existingBytes = byteArrayOf(99)
        try {
            assertTrue(parent.mkdirs())
            finalTarget.writeBytes(existingBytes)

            val published = createWrapper().publishForTesting(source(path, bytes), baseTarget, path, exclusiveOwner = false)
            val recovery = File(parent, "${finalTarget.nameWithoutExtension}.recovered.${finalTarget.extension}")

            assertEquals(recovery.absolutePath, published.absolutePath)
            assertContentEquals(bytes, published.readBytes())
            assertContentEquals(existingBytes, finalTarget.readBytes())
            assertTrue(findParts(parent).isEmpty())
        } finally {
            parent.deleteRecursively()
        }
    }

    @Test
    fun damagedRecoveryOccupantFailsWithoutCreatingAnotherRecoveryVersion() {
        val parent = tempRoot("cryptor-recovery-conflict")
        val path = "music/recovery-conflict.mp3"
        val bytes = byteArrayOf(41, 42, 43, 44)
        val baseTarget = File(parent, CryptorAudioWrapper.buildCacheFileName(path))
        val finalTarget = expectedFinal(parent, path, bytes)
        val recovery = File(parent, "${finalTarget.nameWithoutExtension}.recovered.${finalTarget.extension}")
        val corrupt = byteArrayOf(91, 92, 93, 94)

        try {
            assertTrue(parent.mkdirs())
            finalTarget.writeBytes(byteArrayOf(1))
            recovery.writeBytes(corrupt)

            val failure = assertFailsWith<GdxRuntimeException> {
                createWrapper().publishForTesting(source(path, bytes), baseTarget, path, exclusiveOwner = false)
            }

            assertTrue(failure.cause is IOException)
            assertContentEquals(corrupt, recovery.readBytes())
            assertTrue(recovery.isFile, "non-exclusive recovery is bounded to one deterministic file")
            assertTrue(findParts(parent).isEmpty())
        } finally {
            parent.deleteRecursively()
        }
    }

    @Test
    fun damagedPublishedFinalRepairsAfterRestartForExclusiveAndDesktopOwners() {
        listOf(true, false).forEach { exclusiveOwner ->
            val root = tempRoot("cryptor-damaged-restart-$exclusiveOwner")
            val previousFiles = Gdx.files
            val previousApp = Gdx.app
            val previousTempDir = System.getProperty("java.io.tmpdir")
            val path = "music/damaged-$exclusiveOwner.mp3"
            val bytes = byteArrayOf(31, 32, 33, 34, 35)
            var sourceReads = 0
            val source = object : FileHandle(path, Files.FileType.Internal) {
                override fun path(): String = path
                override fun read(): InputStream {
                    sourceReads++
                    return ByteArrayInputStream(bytes)
                }
            }
            val paths = mutableListOf<String>()
            val music = proxyOf(Music::class.java)
            val audio = Proxy.newProxyInstance(Audio::class.java.classLoader, arrayOf(Audio::class.java)) { _, method, args ->
                if (method.name == "newMusic") {
                    val handle = args!![0] as FileHandle
                    assertContentEquals(bytes, handle.readBytes())
                    paths += handle.path()
                    music
                } else null
            } as Audio

            try {
                assertTrue(root.mkdirs())
                System.setProperty("java.io.tmpdir", root.absolutePath)
                val files = filesProxy(root, mapOf(path to source))
                Gdx.files = files
                Gdx.app = application(Application.ApplicationType.Desktop)
                CryptorAudioWrapper.clearAudioMemoForTesting()
                CryptorAudioWrapper(audio).apply {
                    exclusiveCacheOwnerOverrideForTesting = exclusiveOwner
                }.newMusic(CryptorFilesWrapper(files).internal(path))
                val originalFinal = File(paths.single())
                assertContentEquals(bytes, originalFinal.readBytes())

                originalFinal.writeBytes(byteArrayOf(90, 91, 92, 93, 94)) // Same-size corruption must be detected.
                CryptorAudioWrapper.clearAudioMemoForTesting()
                CryptorAudioWrapper(audio).apply {
                    exclusiveCacheOwnerOverrideForTesting = exclusiveOwner
                }.newMusic(CryptorFilesWrapper(files).internal(path))

                assertEquals(2, sourceReads, "restart should decrypt and verify the damaged cached final")
                assertEquals(2, paths.size)
                if (exclusiveOwner) {
                    assertEquals(originalFinal.absolutePath, paths.last(), "exclusive owner repairs in place")
                    assertContentEquals(bytes, originalFinal.readBytes())
                } else {
                    assertNotEquals(originalFinal.absolutePath, paths.last(), "desktop must switch to recovery path")
                    assertTrue(File(paths.last()).name.contains(".recovered."))
                    assertContentEquals(byteArrayOf(90, 91, 92, 93, 94), originalFinal.readBytes())
                    assertContentEquals(bytes, File(paths.last()).readBytes())
                }
            } finally {
                CryptorAudioWrapper.clearAudioMemoForTesting()
                Gdx.files = previousFiles
                Gdx.app = previousApp
                restoreProperty("java.io.tmpdir", previousTempDir)
                root.deleteRecursively()
            }
        }
    }

    @Test
    fun occupiedDirectoryFinalUsesRecoveryPathForEitherOwner() {
        listOf(true, false).forEach { exclusiveOwner ->
            val parent = tempRoot("cryptor-directory-final-$exclusiveOwner")
            val path = "music/directory-$exclusiveOwner.mp3"
            val bytes = byteArrayOf(6, 2, 6, 4)
            val baseTarget = File(parent, CryptorAudioWrapper.buildCacheFileName(path))
            val finalTarget = expectedFinal(parent, path, bytes)
            val recovery = File(parent, "${finalTarget.nameWithoutExtension}.recovered.${finalTarget.extension}")

            try {
                assertTrue(parent.mkdirs())
                assertTrue(finalTarget.mkdir())
                val published = createWrapper().publishForTesting(
                    source(path, bytes),
                    baseTarget,
                    path,
                    exclusiveOwner
                )

                assertEquals(recovery.absolutePath, published.absolutePath)
                assertTrue(finalTarget.isDirectory, "directory collisions are preserved")
                assertContentEquals(bytes, recovery.readBytes())
            } finally {
                parent.deleteRecursively()
            }
        }
    }

    @Test
    fun failedRenameReusesConcurrentIdenticalPublish() {
        val parent = tempRoot("cryptor-content-concurrent")
        val path = "music/concurrent.mp3"
        val bytes = byteArrayOf(4, 3, 2, 1)
        val baseTarget = File(parent, CryptorAudioWrapper.buildCacheFileName(path))
        val finalTarget = expectedFinal(parent, path, bytes)

        try {
            assertTrue(parent.mkdirs())
            val published = createWrapper().publishForTesting(
                source(path, bytes),
                baseTarget,
                path,
                exclusiveOwner = false,
                renameStage = { staging, destination ->
                    assertEquals(finalTarget.absolutePath, destination.absolutePath)
                    destination.writeBytes(staging.readBytes()) // Simulate another writer winning the race.
                    false
                }
            )

            assertEquals(finalTarget.absolutePath, published.absolutePath)
            assertContentEquals(bytes, finalTarget.readBytes())
            assertTrue(findParts(parent).isEmpty())
        } finally {
            parent.deleteRecursively()
        }
    }

    @Test
    fun failedRenameWithoutConcurrentFinalThrowsAndDeletesOnlyOwnStage() {
        val parent = tempRoot("cryptor-content-rename-failure")
        val path = "music/failure.mp3"
        val bytes = byteArrayOf(8, 9, 10, 11)
        val baseTarget = File(parent, CryptorAudioWrapper.buildCacheFileName(path))
        val unrelatedFinal = File(parent, "unrelated-content.mp3")

        try {
            assertTrue(parent.mkdirs())
            unrelatedFinal.writeText("keep")
            val failure = assertFailsWith<GdxRuntimeException> {
                createWrapper().publishForTesting(
                    source(path, bytes),
                    baseTarget,
                    path,
                    exclusiveOwner = false,
                    renameStage = { _, _ -> false }
                )
            }

            assertTrue(failure.cause is IOException)
            assertTrue(failure.cause?.message.orEmpty().contains("stage="))
            assertTrue(failure.cause?.message.orEmpty().contains("target="))
            assertTrue(unrelatedFinal.isFile, "failure must not delete any pre-existing final")
            assertTrue(findParts(parent).isEmpty(), "failure must clean up only its own stage")
            assertFalse(expectedFinal(parent, path, bytes).exists())
        } finally {
            parent.deleteRecursively()
        }
    }

    @Test
    fun publicationRetainsSupersededVersionsForReaders() {
        listOf(false, true).forEach { exclusiveOwner ->
            val parent = tempRoot("cryptor-retained-versions-$exclusiveOwner")
            val path = "music/retained-$exclusiveOwner.mp3"
            val bytes = byteArrayOf(1, 4, 9, 16)
            val baseTarget = File(parent, CryptorAudioWrapper.buildCacheFileName(path))
            val previousVersion = contentVersion(parent, path, "f".repeat(64))

            try {
                assertTrue(parent.mkdirs())
                baseTarget.writeText("legacy version")
                previousVersion.writeText("previous content version")

                val published = createWrapper().publishForTesting(
                    source(path, bytes),
                    baseTarget,
                    path,
                    exclusiveOwner
                )

                assertContentEquals(bytes, published.readBytes())
                assertEquals("legacy version", baseTarget.readText())
                assertEquals("previous content version", previousVersion.readText())
            } finally {
                parent.deleteRecursively()
            }
        }
    }

    @Test
    fun sameProcessWarmLoadUsesMemoWithoutReadingSourceAgain() {
        val root = tempRoot("cryptor-warm-cache")
        val previousFiles = Gdx.files
        val previousApp = Gdx.app
        val previousTempDir = System.getProperty("java.io.tmpdir")
        val path = "music/warm.mp3"
        val bytes = byteArrayOf(11, 12, 13, 14)
        var reads = 0
        val source = object : FileHandle(path, Files.FileType.Internal) {
            override fun path(): String = path
            override fun read(): InputStream {
                reads++
                return ByteArrayInputStream(bytes)
            }
        }
        val publishedPaths = mutableListOf<String>()
        val music = proxyOf(Music::class.java)
        val audio = Proxy.newProxyInstance(Audio::class.java.classLoader, arrayOf(Audio::class.java)) { _, method, args ->
            if (method.name == "newMusic") {
                publishedPaths += (args!![0] as FileHandle).path()
                music
            } else null
        } as Audio

        try {
            assertTrue(root.mkdirs())
            System.setProperty("java.io.tmpdir", root.absolutePath)
            val files = filesProxy(root, mapOf(path to source))
            Gdx.files = files
            Gdx.app = null
            CryptorAudioWrapper.clearAudioMemoForTesting()
            val wrappedSource = CryptorFilesWrapper(files).internal(path)
            val wrapper = CryptorAudioWrapper(audio)
            wrapper.newMusic(wrappedSource)
            wrapper.newMusic(wrappedSource)

            assertEquals(1, reads, "a warm packaged-asset load must hit the in-process memo")
            assertEquals(publishedPaths[0], publishedPaths[1])
            assertContentEquals(bytes, File(publishedPaths.last()).readBytes())
        } finally {
            CryptorAudioWrapper.clearAudioMemoForTesting()
            Gdx.files = previousFiles
            Gdx.app = previousApp
            restoreProperty("java.io.tmpdir", previousTempDir)
            root.deleteRecursively()
        }
    }

    @Test
    fun simulatedRestartReadsOnceThenReusesVerifiedDiskFinalWithoutRename() {
        val root = tempRoot("cryptor-restart-cache")
        val previousFiles = Gdx.files
        val previousApp = Gdx.app
        val previousTempDir = System.getProperty("java.io.tmpdir")
        val path = "music/restart.mp3"
        val bytes = byteArrayOf(15, 16, 17, 18)
        var reads = 0
        val source = object : FileHandle(path, Files.FileType.Internal) {
            override fun path(): String = path
            override fun read(): InputStream {
                reads++
                return ByteArrayInputStream(bytes)
            }
        }
        val publishedPaths = mutableListOf<String>()
        val music = proxyOf(Music::class.java)
        val audio = Proxy.newProxyInstance(Audio::class.java.classLoader, arrayOf(Audio::class.java)) { _, method, args ->
            if (method.name == "newMusic") {
                publishedPaths += (args!![0] as FileHandle).path()
                music
            } else null
        } as Audio

        try {
            assertTrue(root.mkdirs())
            System.setProperty("java.io.tmpdir", root.absolutePath)
            val files = filesProxy(root, mapOf(path to source))
            Gdx.files = files
            Gdx.app = null
            CryptorAudioWrapper.clearAudioMemoForTesting()
            CryptorAudioWrapper(audio).newMusic(CryptorFilesWrapper(files).internal(path))
            val firstFinal = File(publishedPaths.single())
            assertContentEquals(bytes, firstFinal.readBytes())

            CryptorAudioWrapper.clearAudioMemoForTesting() // Simulate process memory loss across a restart.
            val restartedWrapper = CryptorAudioWrapper(audio).apply {
                renameStageForTesting = { _, _ -> error("verified disk final must be reused without rename") }
            }
            restartedWrapper.newMusic(CryptorFilesWrapper(files).internal(path))

            assertEquals(2, reads, "a restarted process decrypts once before the disk final can be verified")
            assertEquals(publishedPaths[0], publishedPaths[1])
            assertContentEquals(bytes, firstFinal.readBytes())
        } finally {
            CryptorAudioWrapper.clearAudioMemoForTesting()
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
            override fun read(): InputStream = ByteArrayInputStream(if (++reads == 1) firstBytes else retryBytes)
        }
        val audio = Proxy.newProxyInstance(Audio::class.java.classLoader, arrayOf(Audio::class.java)) { _, method, args ->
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
            }

            val failure = assertFailsWith<GdxRuntimeException> { wrapper.newMusic(source) }

            assertTrue(failure.cause is IOException, "rename failure must remain available as the I/O cause")
            assertTrue(failure.suppressed.any { it === decoderFailure }, "retry failure must retain the decoder rejection")
            assertEquals(1, attempts, "second backend attempt should not run after stage publication fails")
            assertTrue(File(requireNotNull(publishedPath)).isFile)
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
    fun androidExclusiveOwnershipRequiresExactPackageProcessName() {
        fun commandLine(processName: String): ByteArray = processName.toByteArray(Charsets.UTF_8) + byteArrayOf(0)

        assertTrue(CryptorAudioWrapper.isAndroidMainProcess(commandLine("com.example.game"), "com.example.game"))
        assertFalse(CryptorAudioWrapper.isAndroidMainProcess(commandLine("com.example.game:remote"), "com.example.game"))
        assertFalse(CryptorAudioWrapper.isAndroidMainProcess(commandLine("com.worker"), "com.example.game"))
        assertFalse(CryptorAudioWrapper.isAndroidMainProcess(null, "com.example.game"), "unreadable cmdline must fail closed")
        assertFalse(CryptorAudioWrapper.isAndroidMainProcess(commandLine("com.example.game"), null))
        assertFalse(
            CryptorAudioWrapper.isAndroidMainProcess(
                commandLine("com.example.game"),
                CryptorAudioWrapper.reflectPackageName(application(Application.ApplicationType.Android))
            ),
            "reflection failure to expose getPackageName must fail closed"
        )
        assertTrue(CryptorAudioWrapper.isExclusiveCacheOwner(Application.ApplicationType.iOS))
        assertFalse(CryptorAudioWrapper.isExclusiveCacheOwner(Application.ApplicationType.Desktop))
        assertFalse(CryptorAudioWrapper.isExclusiveCacheOwner(null))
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

            CryptorAudioWrapper.cleanupOldKeyCacheDirectories(parent, "current", exclusiveOwner = false)
            assertTrue(otherKey.isDirectory, "desktop must not sweep another app's cache")
            CryptorAudioWrapper.cleanupOldKeyCacheDirectories(parent, "current", exclusiveOwner = true)

            assertTrue(current.isDirectory)
            assertFalse(otherKey.exists(), "exclusive owner may reclaim old key cache")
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
        Proxy.newProxyInstance(Audio::class.java.classLoader, arrayOf(Audio::class.java)) { _, _, _ -> null } as Audio
    )

    private fun filesProxy(root: File, internalFiles: Map<String, FileHandle> = emptyMap()): Files = Proxy.newProxyInstance(
        Files::class.java.classLoader,
        arrayOf(Files::class.java)
    ) { _, method, args ->
        when (method.name) {
            "absolute" -> FileHandle(File(args!![0] as String))
            "local" -> FileHandle(File(root, args!![0] as String))
            "internal" -> internalFiles.getValue(args!![0] as String)
            else -> throw UnsupportedOperationException("Unexpected Files call: ${method.name}")
        }
    } as Files

    private fun application(type: Application.ApplicationType): Application = Proxy.newProxyInstance(
        Application::class.java.classLoader,
        arrayOf(Application::class.java)
    ) { _, method, _ -> if (method.name == "getType") type else null } as Application

    private fun <T> proxyOf(type: Class<T>): T =
        Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, _, _ -> null } as T

    private fun expectedFinal(parent: File, path: String, bytes: ByteArray): File = File(
        parent,
        CryptorAudioWrapper.buildContentAddressedCacheFileName(
            path,
            MessageDigest.getInstance("SHA-256").digest(bytes)
        )
    )

    private fun contentVersion(parent: File, path: String, version: String): File {
        val base = CryptorAudioWrapper.buildCacheFileName(path)
        val extensionStart = base.lastIndexOf('.').takeIf { it > 0 }
        val name = if (extensionStart == null) {
            "${base}_$version"
        } else {
            "${base.substring(0, extensionStart)}_$version${base.substring(extensionStart)}"
        }
        return File(parent, name)
    }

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
