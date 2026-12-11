import com.badlogic.gdx.Application
import com.badlogic.gdx.Audio
import com.badlogic.gdx.Files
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
                    appType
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
                Application.ApplicationType.Desktop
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
                        appType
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
}
