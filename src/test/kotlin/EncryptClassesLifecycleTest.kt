import com.badlogic.gdx.Audio
import com.badlogic.gdx.Files
import com.badlogic.gdx.Gdx
import com.badlogic.gdx.audio.Music
import com.badlogic.gdx.files.FileHandle
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.lang.reflect.Proxy
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.gradle.testfixtures.ProjectBuilder
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes

class EncryptClassesLifecycleTest {

    @Test
    fun injectedCreateThenResumeStreamsColdAudioWithoutNestingWrappers() {
        val root = File(
            System.getProperty("java.io.tmpdir"),
            "cryptor-lifecycle-${System.nanoTime()}"
        )
        val previousFiles = Gdx.files
        val previousAudio = Gdx.audio
        val previousApp = Gdx.app
        val previousTempDir = System.getProperty("java.io.tmpdir")
        val path = "music/resume-${System.nanoTime()}.mp3"
        val expectedBytes = byteArrayOf(3, 5, 8, 13, 21)
        val source = StreamingLifecycleFileHandle(path, expectedBytes)
        val files = filesBackend(source)
        val audio = audioBackend(expectedBytes)

        try {
            root.mkdirs()
            System.setProperty("java.io.tmpdir", root.absolutePath)
            Gdx.files = files
            Gdx.audio = audio
            Gdx.app = null

            val classesDir = File(root, "classes").apply { mkdirs() }
            val fixtureName = "LifecycleFixture${System.nanoTime().toString().replace('-', 'n')}"
            val baseName = "${fixtureName}Base"
            File(classesDir, "$baseName.class").writeBytes(gameClass(baseName, "com/badlogic/gdx/Game", true))
            File(classesDir, "$fixtureName.class").writeBytes(gameClass(fixtureName, baseName, false))
            val task = ProjectBuilder.builder().build().tasks.create(
                "patchLifecycle",
                EncryptClassesTask::class.java
            )
            EncryptClassesTask::class.java
                .getDeclaredMethod(
                    "patchGdxFilesActivation",
                    File::class.java,
                    String::class.java,
                    String::class.java
                )
                .apply { isAccessible = true }
                .invoke(task, classesDir, "CryptorFilesWrapper", "CryptorAudioWrapper")

            val fixtureBytes = mapOf(
                fixtureName to File(classesDir, "$fixtureName.class").readBytes(),
                baseName to File(classesDir, "$baseName.class").readBytes()
            )
            val gameClass = object : ClassLoader(EncryptClassesLifecycleTest::class.java.classLoader) {
                override fun findClass(name: String): Class<*> {
                    val bytes = fixtureBytes[name] ?: return super.findClass(name)
                    return defineClass(name, bytes, 0, bytes.size)
                }
            }.loadClass(fixtureName)
            val game = gameClass.getConstructor().newInstance()
            gameClass.getMethod("create").invoke(game)
            gameClass.getMethod("resume").invoke(game)
            Gdx.audio.newMusic(Gdx.files.internal(path))
            assertEquals(0, source.readBytesCalls, "cold audio must stream from the backing handle")
            assertEquals(1, source.readCalls, "cold audio should open the backing stream once")

            assertSingleWrapper(Gdx.files, CryptorFilesWrapper::class.java, files)
            assertSingleWrapper(Gdx.audio, CryptorAudioWrapper::class.java, audio)

            val refreshedFiles = filesBackend(source)
            Gdx.files = refreshedFiles
            gameClass.getMethod("resume").invoke(game)
            assertSingleWrapper(Gdx.files, CryptorFilesWrapper::class.java, refreshedFiles)
            assertSingleWrapper(Gdx.audio, CryptorAudioWrapper::class.java, audio)

            val refreshedAudio = audioBackend(expectedBytes)
            Gdx.audio = refreshedAudio
            gameClass.getMethod("resume").invoke(game)
            assertSingleWrapper(Gdx.files, CryptorFilesWrapper::class.java, refreshedFiles)
            assertSingleWrapper(Gdx.audio, CryptorAudioWrapper::class.java, refreshedAudio)
        } finally {
            Gdx.files = previousFiles
            Gdx.audio = previousAudio
            Gdx.app = previousApp
            restoreProperty("java.io.tmpdir", previousTempDir)
            root.deleteRecursively()
        }
    }

    private fun gameClass(name: String, superName: String, implementLifecycle: Boolean): ByteArray {
        val writer = ClassWriter(0)
        writer.visit(
            Opcodes.V11,
            Opcodes.ACC_PUBLIC,
            name,
            null,
            superName,
            null
        )
        writer.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null).apply {
            visitCode()
            visitVarInsn(Opcodes.ALOAD, 0)
            visitMethodInsn(
                Opcodes.INVOKESPECIAL,
                superName,
                "<init>",
                "()V",
                false
            )
            visitInsn(Opcodes.RETURN)
            visitMaxs(1, 1)
            visitEnd()
        }
        if (implementLifecycle) {
            listOf("create", "resume").forEach { method ->
                writer.visitMethod(Opcodes.ACC_PUBLIC, method, "()V", null, null).apply {
                    visitCode()
                    visitInsn(Opcodes.RETURN)
                    visitMaxs(0, 1)
                    visitEnd()
                }
            }
        }
        writer.visitEnd()
        return writer.toByteArray()
    }

    private fun assertSingleWrapper(actual: Any, wrapperType: Class<*>, expectedDelegate: Any) {
        assertTrue(wrapperType.isInstance(actual), "${wrapperType.simpleName} was not installed")
        val delegate = wrapperType.getDeclaredField("delegate").apply { isAccessible = true }.get(actual)
        assertTrue(
            delegate === expectedDelegate,
            "resume must preserve the expected backend as the sole delegate " +
                "(expected identity=${System.identityHashCode(expectedDelegate)}, " +
                "actual identity=${System.identityHashCode(delegate)})"
        )
    }

    private fun filesBackend(source: FileHandle): Files = proxy<Files>(Files::class.java) { method, args ->
        when (method.name) {
            "internal" -> source
            "absolute" -> FileHandle(File(args!![0] as String))
            else -> throw UnsupportedOperationException("Unexpected Files call: ${method.name}")
        }
    }

    private fun audioBackend(expectedBytes: ByteArray): Audio = proxy<Audio>(Audio::class.java) { method, args ->
        if (method.name == "newMusic") {
            assertContentEquals(expectedBytes, (args!![0] as FileHandle).readBytes())
            proxy<Music>(Music::class.java) { _, _ -> null }
        } else {
            null
        }
    }

    private fun restoreProperty(name: String, previous: String?) {
        if (previous == null) System.clearProperty(name) else System.setProperty(name, previous)
    }

    @Suppress("UNCHECKED_CAST")
    private fun <T> proxy(
        type: Class<T>,
        handler: (java.lang.reflect.Method, Array<out Any?>?) -> Any?
    ): T = Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, method, args ->
        handler(method, args)
    } as T

    private class StreamingLifecycleFileHandle(
        private val assetPath: String,
        private val bytes: ByteArray
    ) : FileHandle(assetPath, Files.FileType.Internal) {
        var readCalls = 0
        var readBytesCalls = 0

        override fun path(): String = assetPath
        override fun read(): InputStream {
            readCalls++
            return ByteArrayInputStream(bytes)
        }
        override fun readBytes(): ByteArray {
            readBytesCalls++
            return bytes.copyOf()
        }
        override fun exists(): Boolean = true
    }
}
