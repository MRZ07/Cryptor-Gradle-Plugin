import com.badlogic.gdx.Audio
import com.badlogic.gdx.Application
import com.badlogic.gdx.Files
import com.badlogic.gdx.Gdx
import com.badlogic.gdx.audio.Music
import com.badlogic.gdx.files.FileHandle
import java.io.File
import java.lang.reflect.Proxy
import org.gradle.testfixtures.ProjectBuilder
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.test.assertTrue

class InjectedRuntimePackagingTest {

    @Test
    fun injectedWrapperFamiliesRunWithoutPluginOriginalClasses() {
        val root = File(System.getProperty("java.io.tmpdir"), "cryptor-injected-runtime-${System.nanoTime()}")
        val previousFiles = Gdx.files
        val previousApp = Gdx.app
        val previousTempDir = System.getProperty("java.io.tmpdir")
        val source = File(root, "music/injected.mp3")
        val expectedBytes = byteArrayOf(13, 21, 34, 55)
        val music = proxyOf(Music::class.java)
        var backendCalls = 0
        val audio = Proxy.newProxyInstance(
            Audio::class.java.classLoader,
            arrayOf(Audio::class.java)
        ) { _, method, args ->
            if (method.name == "newMusic") {
                backendCalls++
                assertContentEquals(expectedBytes, (args!![0] as FileHandle).readBytes())
                music
            } else {
                null
            }
        } as Audio
        val files = Proxy.newProxyInstance(
            Files::class.java.classLoader,
            arrayOf(Files::class.java)
        ) { _, method, args ->
            when (method.name) {
                "absolute" -> FileHandle(File(args!![0] as String))
                "local" -> FileHandle(File(root, args!![0] as String))
                else -> throw UnsupportedOperationException("Unexpected Files call: ${method.name}")
            }
        } as Files

        try {
            assertTrue(source.parentFile.mkdirs())
            source.writeBytes(expectedBytes)
            System.setProperty("java.io.tmpdir", root.absolutePath)
            Gdx.files = files
            Gdx.app = null

            val output = File(root, "injected-classes").apply { mkdirs() }
            val key = 0x13579BDF2468ACE0L
            val filesName = CryptorPlugin.deriveFilesWrapperName(key)
            val audioName = CryptorPlugin.deriveAudioWrapperName(key)
            val decryptorName = CryptorPlugin.deriveClassName(key)
            val decryptorMethod = CryptorPlugin.deriveMethodName(key)
            val task = ProjectBuilder.builder().build().tasks.create(
                "injectRuntimeFamilies",
                EncryptClassesTask::class.java
            )
            EncryptClassesTask::class.java.getDeclaredMethod(
                "injectCryptorFilesWrapper",
                File::class.java,
                java.lang.Long.TYPE
            ).apply { isAccessible = true }.invoke(task, output, key)
            EncryptClassesTask::class.java.getDeclaredMethod(
                "injectDecryptor",
                File::class.java,
                java.lang.Long.TYPE,
                String::class.java,
                String::class.java
            ).apply { isAccessible = true }.invoke(task, output, key, decryptorName, decryptorMethod)

            val emittedClassNames = output.listFiles().orEmpty()
                .filter { it.isFile && it.name.endsWith(".class") }
                .map { it.name.removeSuffix(".class") }
                .toSet()
            val expectedNames = listOf(
                "CryptorFilesWrapper" to filesName,
                "CryptorAudioWrapper" to audioName,
                "AesFileEncryptor" to "AesFileEncryptor",
                "CryptorDiagnostics" to "CryptorDiagnostics",
                "StringDecryptor" to decryptorName
            ).flatMap { (sourceOuter, destinationOuter) ->
                classFamilyNames(sourceOuter).map { sourceName ->
                    destinationOuter + sourceName.removePrefix(sourceOuter)
                }
            }.toSet()
            assertEquals(expectedNames, emittedClassNames, "every injected outer/nested class must be copied")

            val loader = InjectedOnlyClassLoader(
                output,
                InjectedRuntimePackagingTest::class.java.classLoader,
                childFirstRoots = setOf(filesName, audioName, "AesFileEncryptor", "CryptorDiagnostics", decryptorName),
                blockedRoots = setOf("CryptorFilesWrapper", "CryptorAudioWrapper", "StringDecryptor")
            )
            assertFailsWith<ClassNotFoundException> { loader.loadClass("CryptorAudioWrapper") }
            assertFailsWith<ClassNotFoundException> { loader.loadClass("CryptorFilesWrapper") }
            assertFailsWith<ClassNotFoundException> { loader.loadClass("StringDecryptor") }

            val plaintext = "injected-runtime-string"
            val encrypted = XorEncryptor.encrypt(plaintext, key).toString(Charsets.ISO_8859_1)
            val decrypted = loader.loadClass(decryptorName)
                .getMethod(decryptorMethod, String::class.java)
                .invoke(null, encrypted)
            assertEquals(plaintext, decrypted, "injected/remapped decryptor family must execute")

            val injectedAudioClass = loader.loadClass(audioName)
            val injectedAudio = injectedAudioClass
                .getConstructor(Audio::class.java)
                .newInstance(audio)
            val result = injectedAudioClass
                .getMethod("newMusic", FileHandle::class.java)
                .invoke(injectedAudio, FileHandle(source))

            assertSame(music, result)
            assertTrue(backendCalls == 1, "injected audio wrapper must reach the backend through publish")

            val audioCompanionClass = loader.loadClass("$audioName\$Companion")
            val audioCompanion = injectedAudioClass.getDeclaredField("Companion")
                .apply { isAccessible = true }
                .get(null)
            val isExclusive = audioCompanionClass
                .methods.single {
                    it.name.startsWith("isExclusiveCacheOwner") &&
                        it.parameterTypes.contentEquals(arrayOf(Application.ApplicationType::class.java))
                }
                .invoke(audioCompanion, Application.ApplicationType.Android)
            assertEquals(false, isExclusive, "missing package reflection must fail closed in injected predicate")
        } finally {
            Gdx.files = previousFiles
            Gdx.app = previousApp
            restoreProperty("java.io.tmpdir", previousTempDir)
            root.deleteRecursively()
        }
    }

    private fun <T> proxyOf(type: Class<T>): T =
        Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, _, _ -> null } as T

    private fun classFamilyNames(outer: String): Set<String> {
        val classesRoot = File(EncryptClassesTask::class.java.protectionDomain.codeSource.location.toURI())
        val prefix = "$outer\$"
        return classesRoot.listFiles().orEmpty()
            .filter { it.isFile && it.extension == "class" && (it.name == "$outer.class" || it.name.startsWith(prefix)) }
            .map { it.name.removeSuffix(".class") }
            .toSet()
    }

    private fun restoreProperty(name: String, previous: String?) {
        if (previous == null) System.clearProperty(name) else System.setProperty(name, previous)
    }

    private class InjectedOnlyClassLoader(
        private val classesDir: File,
        parent: ClassLoader,
        private val childFirstRoots: Set<String>,
        private val blockedRoots: Set<String>
    ) : ClassLoader(parent) {
        override fun loadClass(name: String, resolve: Boolean): Class<*> =
            synchronized(getClassLoadingLock(name)) {
                findLoadedClass(name)?.let { return@synchronized it }
                val blocked = blockedRoots.any { name == it || name.startsWith("$it\$") }
                if (blocked) throw ClassNotFoundException(name)

                val childFirst = childFirstRoots.any { name == it || name.startsWith("$it\$") }
                val loaded = if (childFirst) {
                    findClass(name)
                } else {
                    parent.loadClass(name)
                }
                if (resolve) resolveClass(loaded)
                loaded
            }

        override fun findClass(name: String): Class<*> {
            val classFile = File(classesDir, name.replace('.', File.separatorChar) + ".class")
            if (!classFile.isFile) throw ClassNotFoundException(name)
            val bytes = classFile.readBytes()
            return defineClass(name, bytes, 0, bytes.size)
        }
    }
}
