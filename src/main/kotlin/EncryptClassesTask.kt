import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.*
import org.objectweb.asm.*
import org.objectweb.asm.Opcodes.*
import org.objectweb.asm.commons.ClassRemapper
import org.objectweb.asm.commons.Remapper
import org.objectweb.asm.tree.*
import java.io.File
import java.net.JarURLConnection
import java.util.jar.JarFile

/**
 * Gradle task that:
 *  1. Walks all .class files under [inputDirs] (and optionally [inputDir]).
 *  2. Replaces every LDC string instruction with an INVOKESTATIC to the injected decryptor.
 *  3. Copies inputs → [outputDir] (or transforms in-place on JVM tasks).
 *  4. Injects the decryptor class (with the real key patched in) using the obfuscated
 *     [decryptorClassName] / [decryptorMethodName] so the runtime class is never named
 *     "StringDecryptor" and the method is never called "decrypt" in the output bytecode.
 */
@CacheableTask
abstract class EncryptClassesTask : DefaultTask() {

    /**
     * Multiple compile-output directories to encrypt (e.g. Kotlin + Java classes).
     * Used by the JVM wiring path.
     */
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val inputDirs: ConfigurableFileCollection

    /**
     * Single directory variant kept for backward compatibility with the Android wiring path.
     * If set, its contents are merged into the processing alongside [inputDirs].
     */
    @get:Optional
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val inputDir: DirectoryProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @get:Input
    abstract val encryptionKey: Property<Long>

    @get:Input
    abstract val excludePackages: ListProperty<String>

    /** Internal name (slash-separated) of the injected decryptor class, e.g. "ieuifi". */
    @get:Input
    abstract val decryptorClassName: Property<String>

    /** Method name of the decryption entry point, e.g. "ro". */
    @get:Input
    abstract val decryptorMethodName: Property<String>

    /**
     * When true (default), string LDC instructions in class files are replaced with
     * an INVOKESTATIC call to the injected decryptor. When false, class files are
     * copied as-is (but CryptorFilesWrapper is still injected if [injectFilesWrapper] is set).
     */
    @get:Input
    @get:Optional
    abstract val encryptStrings: Property<Boolean>

    /**
     * When true (default), the string decryptor class is injected into the output.
     * Set to false on modules whose dependency already contains the decryptor
     * (e.g. Android modules where :core's JAR already carries it) to avoid
     * 'Type defined multiple times' R8 errors.
     */
    @get:Input
    @get:Optional
    abstract val injectDecryptor: Property<Boolean>

    /**
     * When true, CryptorFilesWrapper and its inner class are injected into the output
     * with KEY_0..KEY_3 patched to the real values.
     */
    @get:Input
    @get:Optional
    abstract val injectFilesWrapper: Property<Boolean>

    /**
     * Hash of the bundled StringDecryptor.class template (injected at runtime into the
     * target project). When this class changes (e.g. encryption algorithm update), the
     * hash changes, and Gradle invalidates the task's build-cache entry — preventing stale
     * cached output from being used with a mismatched encryption algorithm.
     */
    @get:Input
    @get:Optional
    abstract val runtimeDecryptorHash: Property<String>

    // -----------------------------------------------------------------------
    // Always-excluded internal prefixes
    // -----------------------------------------------------------------------
    private val builtinExclusions = listOf(
        "kotlin/",
        "kotlinx/",
        "java/",
        "javax/",
        "android/",
        "StringDecryptor"   // safety: exclude the template class name in case it appears in sources
    )

    @TaskAction
    fun transform() {
        val output        = outputDir.get().asFile
        val key           = encryptionKey.get()
        val extra         = excludePackages.get()
        val decryptClass  = decryptorClassName.get()
        val decryptMethod = decryptorMethodName.get()

        // Also exclude the dynamically-derived decryptor class by its obfuscated name
        val allExclusions = extra + decryptClass

        // Collect all source directories to process
        val sources = mutableListOf<File>()
        inputDirs.files.filter { it.isDirectory }.forEach { sources.add(it) }
        inputDir.orNull?.asFile?.takeIf { it.isDirectory && it !in sources }?.let { sources.add(it) }

        // In-place mode: when output directory equals one of the source directories,
        // modify class files directly without deleting anything.
        val inPlace = sources.any { it.canonicalPath == output.canonicalPath }

        if (!inPlace) {
            output.deleteRecursively()
            output.mkdirs()
        }

        // Hoist constant: evaluated once per task run, not once per file in the parallel loop.
        val doEncrypt = encryptStrings.orElse(true).get()

        // Pre-pass: build the project's own class hierarchy (name→super/interfaces) from all
        // input class files. COMPUTE_FRAMES resolves frame merges against this map instead of
        // Class.forName, which would fail for libGDX etc. (compileOnly on the plugin classpath).
        val hierarchy = if (doEncrypt) {
            EncryptClassesTask.buildHierarchyMap(
                sources.flatMap { it.walkTopDown().filter { f -> f.isFile && f.extension == "class" }.toList() }
            )
        } else {
            emptyMap()
        }

        sources.forEach { inputRoot ->
            inputRoot.walkTopDown().filter { it.isFile }.toList()
                .parallelStream()
                .forEach { classFile ->
                    val relative = classFile.relativeTo(inputRoot)
                    val dest = if (inPlace) classFile else File(output, relative.path)
                    if (!inPlace && dest.exists()) return@forEach
                    if (!inPlace) dest.parentFile?.mkdirs()

                    if (classFile.extension != "class") {
                        if (!inPlace) classFile.copyTo(dest)
                        return@forEach
                    }

                    val internalName = relative.path.removeSuffix(".class").replace(File.separatorChar, '/')
                    if (isExcluded(internalName, allExclusions)) {
                        if (!inPlace) classFile.copyTo(dest)
                        return@forEach
                    }

                    if (doEncrypt) {
                        dest.writeBytes(transformClass(classFile.readBytes(), key, decryptClass, decryptMethod, hierarchy))
                    } else if (!inPlace) {
                        classFile.copyTo(dest)
                    }
                }
        }

        if (encryptStrings.orElse(true).get() && injectDecryptor.orElse(true).get()) {
            injectDecryptor(output, key, decryptClass, decryptMethod)
        }

        if (injectFilesWrapper.orElse(false).get()) {
            injectCryptorFilesWrapper(output, key)
            patchGdxFilesActivation(
                output,
                CryptorPlugin.deriveFilesWrapperName(key),
                CryptorPlugin.deriveAudioWrapperName(key)
            )
        }
    }

    // -----------------------------------------------------------------------
    // ASM transformation
    // -----------------------------------------------------------------------
    private fun transformClass(
        bytes: ByteArray, key: Long,
        decryptorClass: String, decryptorMethod: String,
        hierarchy: Map<String, ClassHierarchyInfo> = emptyMap()
    ): ByteArray = EncryptClassesTask.transformClass(bytes, key, decryptorClass, decryptorMethod, hierarchy)

    companion object {
        internal fun transformClass(
            bytes: ByteArray, key: Long,
            decryptorClass: String, decryptorMethod: String,
            hierarchy: Map<String, ClassHierarchyInfo> = emptyMap()
        ): ByteArray {
            val reader = ClassReader(bytes)
            val needsFrameComputation = hasStringConcatIndy(bytes)
            val writer = if (needsFrameComputation) {
                // COMPUTE_FRAMES is required for classes that contain a StringConcatFactory
                // indy: the rewrite adds new locals, so without recomputing the StackMapTable
                // the frames at branch targets go stale (VerifyError "Inconsistent stackmap
                // frames"). For all other classes frames are preserved verbatim via the
                // copy-mode writer — the ldc→ldc+INVOKESTATIC substitution is stack-neutral
                // and does not invalidate them.
                object : ClassWriter(ClassWriter.COMPUTE_MAXS or ClassWriter.COMPUTE_FRAMES) {
                    override fun getCommonSuperClass(type1: String, type2: String): String {
                        // 1. Resolve against the project's own hierarchy first (app classes are
                        //    not on the plugin classloader — libGDX etc. are compileOnly).
                        val projectCommon = resolveCommonSuperClass(type1, type2, hierarchy)
                        if (projectCommon != "java/lang/Object") return projectCommon
                        // 2. Fall back to ASM's Class.forName resolution (JDK/library types such
                        //    as ArrayList|LinkedList → AbstractList), then to Object on failure.
                        return try {
                            super.getCommonSuperClass(type1, type2)
                        } catch (_: RuntimeException) {
                            "java/lang/Object"
                        }
                    }
                }
            } else {
                ClassWriter(reader, ClassWriter.COMPUTE_MAXS)
            }
            reader.accept(
                EncryptingClassVisitor(writer, key, decryptorClass, decryptorMethod),
                if (needsFrameComputation) ClassReader.EXPAND_FRAMES else 0
            )
            return writer.toByteArray()
        }

        /**
         * True when [bytes] reference `StringConcatFactory` as an invokedynamic bootstrap owner.
         * Only such classes need frame recomputation after the indy rewrite.
         */
        private fun hasStringConcatIndy(bytes: ByteArray): Boolean {
            val marker = "java/lang/invoke/StringConcatFactory".toByteArray(Charsets.UTF_8)
            if (marker.size > bytes.size) return false
            outer@ for (i in 0..bytes.size - marker.size) {
                for (j in marker.indices) {
                    if (bytes[i + j] != marker[j]) continue@outer
                }
                return true
            }
            return false
        }

        /** Minimal per-class superclass metadata captured during the hierarchy pre-pass. */
        internal data class ClassHierarchyInfo(
            val superName: String?,
            val interfaces: List<String>
        )

        /**
         * Builds a class→superclass map from [classFiles] so `getCommonSuperClass` can resolve
         * frame merges against the project's own classes (which are NOT on the plugin's
         * classloader — libGDX etc. are compileOnly). Without this, COMPUTE_FRAMES would fall
         * back to java/lang/Object for any two app classes and silently emit verifier-invalid
         * frames when the merged value is later used through a non-Object method.
         */
        internal fun buildHierarchyMap(classFiles: Iterable<File>): Map<String, ClassHierarchyInfo> {
            val map = HashMap<String, ClassHierarchyInfo>()
            for (file in classFiles) {
                if (file.extension != "class") continue
                try {
                    ClassReader(file.readBytes()).accept(object : ClassVisitor(ASM9) {
                        override fun visit(
                            version: Int, access: Int, name: String,
                            signature: String?, superName: String?, interfaces: Array<out String>?
                        ) {
                            map[name] = ClassHierarchyInfo(
                                superName = superName,
                                interfaces = interfaces?.toList() ?: emptyList()
                            )
                        }
                    }, ClassReader.SKIP_CODE or ClassReader.SKIP_DEBUG or ClassReader.SKIP_FRAMES)
                } catch (_: RuntimeException) {
                    // unreadable class → skip; it cannot contribute hierarchy info
                }
            }
            return map
        }

        /**
         * Resolves the common superclass of [type1] and [type2] against the project's own class
         * hierarchy. Falls back to java/lang/Object only when neither type is reachable through
         * the map (library-only types we cannot introspect).
         */
        private fun resolveCommonSuperClass(
            type1: String, type2: String, hierarchy: Map<String, ClassHierarchyInfo>
        ): String {
            if (type1 == type2) return type1
            if (isSubtype(type2, type1, hierarchy)) return type1
            if (isSubtype(type1, type2, hierarchy)) return type2
            var current = type1
            while (true) {
                val info = hierarchy[current] ?: return "java/lang/Object"
                val superName = info.superName ?: return "java/lang/Object"
                if (isSubtype(type2, superName, hierarchy)) return superName
                current = superName
            }
        }

        /** True when [sub] is assignable to [sup] per the [hierarchy] map. */
        private fun isSubtype(
            sub: String, sup: String, hierarchy: Map<String, ClassHierarchyInfo>
        ): Boolean {
            if (sub == sup) return true
            val info = hierarchy[sub] ?: return false
            if (info.superName != null && isSubtype(info.superName, sup, hierarchy)) return true
            return info.interfaces.any { isSubtype(it, sup, hierarchy) }
        }

        private class EncryptingClassVisitor(
            cv: ClassVisitor,
            private val key: Long,
            private val decryptorClass: String,
            private val decryptorMethod: String
        ) : ClassVisitor(ASM9, cv) {

            override fun visitMethod(
                access: Int, name: String, descriptor: String,
                signature: String?, exceptions: Array<out String>?
            ): MethodVisitor {
                // Buffer the whole method into a MethodNode first: the indy rewrite needs to
                // allocate fresh locals above the method's existing maxLocals (LocalVariablesSorter
                // is unusable here — it renumbers originals and produces verifier-invalid classes
                // when the method already has branch frames). Tree rewrites are applied in
                // visitEnd once the full instruction list and maxLocals are known.
                val methodNode = MethodNode(access, name, descriptor, signature, exceptions)
                return object : MethodVisitor(ASM9, methodNode) {
                    override fun visitEnd() {
                        rewriteMethod(
                            methodNode, key, decryptorClass, decryptorMethod
                        )
                        methodNode.accept(
                            cv.visitMethod(access, name, descriptor, signature, exceptions)
                        )
                    }
                }
            }
        }

        /**
         * Applies all string-encryption rewrites to a buffered [methodNode]:
         *  1. Encrypt every String `ldc` (existing behavior).
         *  2. Rewrite `StringConcatFactory` invokedynamic sites into stack-neutral
         *     `StringBuilder` blocks (Kotlin templates / Java `+`).
         * Fresh locals for saved indy args are allocated starting at the method's original
         * `maxLocals`, so they never collide with the pre-existing local space and the
         * StackMapTable frames stay valid (COMPUTE_FRAMES in the downstream writer rebuilds
         * them from the rewritten code).
         */
        private fun rewriteMethod(
            methodNode: MethodNode, key: Long,
            decryptorClass: String, decryptorMethod: String
        ) {
            val insns = methodNode.instructions
            var nextFreeLocal = methodNode.maxLocals

            for (insn in insns.toArray()) {
                when (insn) {
                    is LdcInsnNode -> {
                        if (insn.cst is String) {
                            val replacement = InsnList()
                            emitEncryptedLdc(replacement, insn.cst as String, key, decryptorClass, decryptorMethod)
                            insns.insert(insn, replacement)
                            insns.remove(insn)
                        }
                    }
                    is InvokeDynamicInsnNode -> {
                        val bsm = insn.bsm
                        if (bsm.owner == "java/lang/invoke/StringConcatFactory" &&
                            bsm.name in setOf("makeConcatWithConstants", "makeConcat")
                        ) {
                            val replacement = rewriteIndy(insn, nextFreeLocal, key, decryptorClass, decryptorMethod)
                            if (replacement != null) {
                                insns.insert(insn, replacement)
                                insns.remove(insn)
                                nextFreeLocal = nextFreeLocal + Type.getArgumentTypes(insn.desc).sumOf { it.size }
                            }
                        }
                    }
                    else -> Unit
                }
            }

            methodNode.maxLocals = nextFreeLocal
        }

        /** Emits `LDC(encrypted); INVOKESTATIC decryptor` (or plaintext LDC on the 65535 guard). */
        private fun emitEncryptedLdc(
            out: InsnList, value: String, key: Long,
            decryptorClass: String, decryptorMethod: String
        ) {
            val saltBytes = XorEncryptor.encrypt(value, key)
            val encryptedString = String(saltBytes, Charsets.ISO_8859_1)
            if (modifiedUtf8Length(encryptedString) > 65535) {
                out.add(LdcInsnNode(value))
                return
            }
            out.add(LdcInsnNode(encryptedString))
            out.add(
                MethodInsnNode(
                    INVOKESTATIC,
                    decryptorClass,
                    decryptorMethod,
                    "(Ljava/lang/String;)Ljava/lang/String;",
                    false
                )
            )
        }

        /** Modified-UTF-8 byte count for an ISO-8859-1 [s] without encoding it. */
        private fun modifiedUtf8Length(s: String): Int {
            var len = 0
            for (c in s) {
                len += when {
                    c.code in 0x0001..0x007F -> 1
                    c.code == 0x0000 || c.code in 0x0080..0x07FF -> 2
                    else -> 3
                }
            }
            return len
        }

        /**
         * Rewrites one `StringConcatFactory` [indy] into a stack-neutral `StringBuilder` block.
         * Returns null (fail-open) when the recipe is malformed — the caller keeps the original
         * invokedynamic. Arg values are saved to fresh locals starting at [baseLocal]; the caller
         * advances the free-local cursor by the args' total slot size.
         */
        private fun rewriteIndy(
            indy: InvokeDynamicInsnNode, baseLocal: Int, key: Long,
            decryptorClass: String, decryptorMethod: String
        ): InsnList? {
            val argTypes = Type.getArgumentTypes(indy.desc)
            val recipe = when (indy.bsm.name) {
                "makeConcat" -> "\u0001".repeat(argTypes.size)
                else -> indy.bsmArgs.getOrNull(0) as? String ?: return null
            }
            val constants = indy.bsmArgs.drop(1)
            val segments = parseRecipe(recipe, argTypes.size, constants.size) ?: return null

            val slots = IntArray(argTypes.size)
            var cursor = baseLocal
            for (i in argTypes.indices) {
                slots[i] = cursor
                cursor += argTypes[i].size
            }

            val out = InsnList()

            // 1. Save args: descriptor order argTypes[0..n-1]; on stack argTypes[n-1] deepest.
            for (i in argTypes.indices.reversed()) {
                out.add(VarInsnNode(argTypes[i].getOpcode(Opcodes.ISTORE), slots[i]))
            }

            // 2. StringBuilder
            out.add(TypeInsnNode(Opcodes.NEW, "java/lang/StringBuilder"))
            out.add(InsnNode(Opcodes.DUP))
            out.add(MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V", false))

            // 3. Segments
            for (seg in segments) when (seg) {
                is Segment.Literal -> {
                    emitEncryptedLdc(out, seg.text, key, decryptorClass, decryptorMethod)
                    emitAppend(out, "(Ljava/lang/String;)Ljava/lang/StringBuilder;")
                }
                is Segment.Arg -> {
                    out.add(VarInsnNode(argTypes[seg.index].getOpcode(Opcodes.ILOAD), slots[seg.index]))
                    emitAppend(out, appendDescriptorFor(argTypes[seg.index]))
                }
                is Segment.Const -> {
                    emitEncryptedLdc(out, java.lang.String.valueOf(constants[seg.index]), key, decryptorClass, decryptorMethod)
                    emitAppend(out, "(Ljava/lang/String;)Ljava/lang/StringBuilder;")
                }
            }

            // 4. toString
            out.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false))
            return out
        }

        // -----------------------------------------------------------------------
        // StringConcatFactory recipe parsing + StringBuilder append helpers
        // -----------------------------------------------------------------------
        private sealed class Segment {
            class Literal(val text: String) : Segment()
            class Arg(val index: Int) : Segment()
            class Const(val index: Int) : Segment()
        }

        private fun parseRecipe(
            recipe: String, argCount: Int, constCount: Int
        ): List<Segment>? {
            val out = mutableListOf<Segment>()
            val run = StringBuilder()
            var argIdx = 0
            var constIdx = 0
            for (c in recipe) when (c) {
                '\u0001' -> {
                    if (run.isNotEmpty()) { out += Segment.Literal(run.toString()); run.setLength(0) }
                    out += Segment.Arg(argIdx++)
                }
                '\u0002' -> {
                    if (run.isNotEmpty()) { out += Segment.Literal(run.toString()); run.setLength(0) }
                    if (constIdx >= constCount) return null
                    out += Segment.Const(constIdx++)
                }
                else -> run.append(c)
            }
            if (run.isNotEmpty()) out += Segment.Literal(run.toString())
            return if (argIdx == argCount && constIdx == constCount) out else null
        }

        private fun appendDescriptorFor(type: Type): String = when (type.sort) {
            Type.INT, Type.BYTE, Type.SHORT -> "(I)Ljava/lang/StringBuilder;"
            Type.LONG -> "(J)Ljava/lang/StringBuilder;"
            Type.FLOAT -> "(F)Ljava/lang/StringBuilder;"
            Type.DOUBLE -> "(D)Ljava/lang/StringBuilder;"
            Type.CHAR -> "(C)Ljava/lang/StringBuilder;"
            Type.BOOLEAN -> "(Z)Ljava/lang/StringBuilder;"
            else -> "(Ljava/lang/Object;)Ljava/lang/StringBuilder;"
        }

        private fun emitAppend(out: InsnList, argDesc: String) {
            out.add(
                MethodInsnNode(
                    INVOKEVIRTUAL, "java/lang/StringBuilder", "append", argDesc, false
                )
            )
        }
    }

    // -----------------------------------------------------------------------
    // Decryptor injection: patch the key, then rename class + method
    // -----------------------------------------------------------------------
    private fun injectDecryptor(
        outputDir: File, key: Long,
        decryptorClass: String, decryptorMethod: String
    ) {
        val classLoader = EncryptClassesTask::class.java.classLoader
        copyClassFamily(classLoader, outputDir, "StringDecryptor", decryptorClass) { className, bytes ->
            val patched = if (className == "StringDecryptor") patchDecryptorKey(bytes, key) else bytes
            renameDecryptor(patched, decryptorClass, decryptorMethod)
        }
    }

    /**
     * Renames the class from "StringDecryptor" to [newClassName] and the "decrypt" method
     * to [newMethodName] using ASM [ClassRemapper] so that all internal references
     * (field descriptors, INVOKESTATIC calls within the class body, etc.) are updated.
     */
    private fun renameDecryptor(
        bytes: ByteArray, newClassName: String, newMethodName: String
    ): ByteArray {
        val reader = ClassReader(bytes)
        val writer = ClassWriter(0)
        val remapper = object : Remapper() {
            override fun map(internalName: String): String =
                if (internalName == "StringDecryptor" || internalName.startsWith("StringDecryptor\$")) {
                    newClassName + internalName.removePrefix("StringDecryptor")
                } else {
                    internalName
                }

            override fun mapMethodName(owner: String, name: String, descriptor: String): String =
                if (owner == "StringDecryptor" && name == "decrypt") newMethodName else name
        }
        reader.accept(ClassRemapper(writer, remapper), 0)
        return writer.toByteArray()
    }

    /**
     * Patches KEY into StringDecryptor's static initializer.
     *
     * The Kotlin compiler omits LCONST_0; PUTSTATIC KEY when the placeholder is 0L
     * (because 0 is already the field default), so we unconditionally prepend
     * LDC key; PUTSTATIC KEY to <clinit>.
     */
    private fun patchDecryptorKey(bytes: ByteArray, key: Long): ByteArray {
        val reader = ClassReader(bytes)
        val writer = ClassWriter(reader, ClassWriter.COMPUTE_MAXS)

        reader.accept(object : ClassVisitor(ASM9, writer) {
            override fun visitMethod(
                access: Int, name: String, descriptor: String,
                signature: String?, exceptions: Array<out String>?
            ): MethodVisitor {
                val mv = super.visitMethod(access, name, descriptor, signature, exceptions)
                if (name == "<clinit>") {
                    return object : MethodVisitor(ASM9, mv) {
                        override fun visitCode() {
                            super.visitCode()
                            mv.visitLdcInsn(key)
                            mv.visitFieldInsn(PUTSTATIC, "StringDecryptor", "KEY", "J")
                        }
                    }
                }
                return mv
            }
        }, 0)

        return writer.toByteArray()
    }

    private fun injectCryptorFilesWrapper(outputDir: File, key: Long) {
        val classLoader  = EncryptClassesTask::class.java.classLoader
        val filesName    = CryptorPlugin.deriveFilesWrapperName(key)
        val audioName    = CryptorPlugin.deriveAudioWrapperName(key)

        copyClassFamily(classLoader, outputDir, "CryptorFilesWrapper", filesName) { className, bytes ->
            val patched = if (className == "CryptorFilesWrapper") {
                patchCryptorFilesWrapperKeys(bytes, key)
            } else {
                bytes
            }
            renameClass(
                renameClass(patched, "CryptorFilesWrapper", filesName),
                "CryptorAudioWrapper",
                audioName
            )
        }
        copyClassFamily(classLoader, outputDir, "CryptorAudioWrapper", audioName) { _, bytes ->
            renameClass(
                renameClass(bytes, "CryptorAudioWrapper", audioName),
                "CryptorFilesWrapper",
                filesName
            )
        }

        // These runtime types retain their names; copy each complete nested class family.
        copyClassFamily(classLoader, outputDir, "AesFileEncryptor", "AesFileEncryptor") { _, bytes -> bytes }
        copyClassFamily(classLoader, outputDir, "CryptorDiagnostics", "CryptorDiagnostics") { _, bytes -> bytes }
    }

    /** Copies an outer class and every recursively nested/synthetic `Outer$*.class` sibling. */
    private fun copyClassFamily(
        classLoader: ClassLoader,
        outputDir: File,
        sourceOuter: String,
        destinationOuter: String,
        transform: (String, ByteArray) -> ByteArray
    ) {
        val classes = readClassFamily(classLoader, sourceOuter)
        classes.forEach { (resourceName, bytes) ->
            val sourceName = resourceName.removeSuffix(".class")
            val destinationName = destinationOuter + sourceName.removePrefix(sourceOuter)
            val destination = File(outputDir, "$destinationName.class")
            destination.parentFile?.mkdirs()
            destination.writeBytes(transform(sourceName, bytes))
        }
    }

    private fun readClassFamily(classLoader: ClassLoader, outerName: String): List<Pair<String, ByteArray>> {
        val outerResource = "$outerName.class"
        val resourceUrl = classLoader.getResource(outerResource)
            ?: error("$outerResource not found in plugin classpath")
        val entries = when (val connection = resourceUrl.openConnection()) {
            is JarURLConnection -> {
                val jarFile = File(connection.jarFileURL.toURI())
                JarFile(jarFile).use { jar ->
                    jar.entries().asSequence()
                        .filter { !it.isDirectory && isClassFamilyEntry(it.name, outerResource, outerName) }
                        .map { entry ->
                            entry.name to jar.getInputStream(entry).use { it.readBytes() }
                        }
                        .toList()
                }
            }
            else -> {
                require(resourceUrl.protocol == "file") {
                    "Unsupported class resource URL for $outerResource: $resourceUrl"
                }
                val outerFile = File(resourceUrl.toURI())
                val outerBase = outerFile.name.removeSuffix(".class")
                outerFile.parentFile.listFiles().orEmpty()
                    .filter { file ->
                        file.isFile && file.name.endsWith(".class") &&
                            (file.name == "$outerBase.class" || file.name.startsWith("$outerBase\$"))
                    }
                    .map { file ->
                        val suffix = file.name.removePrefix(outerBase).removeSuffix(".class")
                        "$outerName$suffix.class" to file.readBytes()
                    }
            }
        }.sortedBy { if (it.first == outerResource) 0 else 1 }

        check(entries.any { it.first == outerResource }) {
            "$outerResource class family was empty; consumer runtime injection would be incomplete"
        }
        return entries
    }

    private fun isClassFamilyEntry(entryName: String, outerResource: String, outerName: String): Boolean =
        entryName == outerResource ||
            (entryName.startsWith("$outerName\$") && entryName.endsWith(".class"))

    /**
     * Renames all occurrences of [oldName] to [newName] inside [bytes].
     *
     * Uses a simple byte-level replacement — no ASM required.
     * Requires [newName] to be the SAME byte length as [oldName] so
     * that constant-pool offsets are preserved.
     */
    private fun renameClass(bytes: ByteArray, oldName: String, newName: String): ByteArray {
        val oldBytes = oldName.toByteArray(Charsets.UTF_8)
        val newBytes = newName.toByteArray(Charsets.UTF_8)
        require(oldBytes.size == newBytes.size) {
            "renameClass: oldName '$oldName' (${oldBytes.size} bytes) and newName '$newName' (${newBytes.size} bytes) must have the same UTF-8 byte length"
        }
        val result = bytes.copyOf()
        var i = 0
        while (i <= result.size - oldBytes.size) {
            var match = true
            for (j in oldBytes.indices) {
                if (result[i + j] != oldBytes[j]) { match = false; break }
            }
            if (match) {
                System.arraycopy(newBytes, 0, result, i, newBytes.size)
                i += oldBytes.size
            } else {
                i++
            }
        }
        return result
    }

    private fun patchCryptorFilesWrapperKeys(bytes: ByteArray, key: Long): ByteArray {
        val reader    = ClassReader(bytes)
        val writer    = ClassWriter(reader, ClassWriter.COMPUTE_MAXS)
        val masterKey = AesFileEncryptor.deriveAesKey(key)
        val parts     = AesFileEncryptor.splitKey(masterKey)
        // Veil constants: injected as fake unrelated integers; XOR'd at runtime to produce key parts
        val veils = intArrayOf(0x5A4F2B1C, 0xD7E3A09F.toInt(), 0x3C8B5E71, 0xF1260D84.toInt())

        reader.accept(object : ClassVisitor(ASM9, writer) {
            override fun visitMethod(
                access: Int, name: String, descriptor: String,
                signature: String?, exceptions: Array<out String>?
            ): MethodVisitor {
                val mv = super.visitMethod(access, name, descriptor, signature, exceptions)
                if (name == "<clinit>") {
                    return object : MethodVisitor(ASM9, mv) {
                        override fun visitCode() {
                            super.visitCode()
                            // Emit: KEY_i = VEIL_i XOR (VEIL_i XOR parts[i])
                            // Neither constant alone is a key part; XOR reveals it at runtime.
                            for (i in 0..3) {
                                mv.visitLdcInsn(veils[i])
                                mv.visitLdcInsn(veils[i] xor parts[i])
                                mv.visitInsn(IXOR)
                                mv.visitFieldInsn(PUTSTATIC, "CryptorFilesWrapper", "KEY_$i", "I")
                            }
                        }
                    }
                }
                return mv
            }
        }, 0)
        return writer.toByteArray()
    }

    // -----------------------------------------------------------------------
    // Gdx.files / Gdx.audio activation:
    //   • prepend wrapper install to create()V  (first launch)
    //   • prepend wrapper install to resume()V  (after Android onResume() resets them)
    //     If the Game subclass does not override resume(), synthesize one that calls
    //     super.resume() so the existing screen lifecycle is preserved.
    //
    // No string literals, no reflection — ProGuard renames both the class reference
    // in the bytecode AND the CryptorFilesWrapper class itself consistently.
    // -----------------------------------------------------------------------
    /**
     * Injects wrapper-install calls into the game's `create()` and `resume()` methods.
     *
     * Supports arbitrary class hierarchies — not just direct `Game` subclasses.
     *
     * Algorithm:
     *  1. Build a complete class-info map from every .class file in [outputDir].
     *  2. Identify all classes that extend `com/badlogic/gdx/Game` (directly or transitively).
     *  3. Find "leaf" classes: game-hierarchy classes with no known subclass in [outputDir].
     *  4. For each leaf, inject the wrapper-install preamble into `create()V` and `resume()V`.
     *     If a method does not exist in the leaf class, synthesize it with a proper `super` call
     *     so that the hierarchy's own implementation still runs after the wrappers are installed.
     *
     * This correctly handles patterns like `MyGame → GameBase → Game` where `MyGame.create()`
     * overrides `GameBase.create()` without calling `super` — wrappers are installed at the
     * most-derived entry point regardless of hierarchy depth.
     */
    private fun patchGdxFilesActivation(outputDir: File, filesWrapperName: String, audioWrapperName: String) {
        // ── Step 1: build class-info map ──────────────────────────────────────
        data class ClassInfo(
            val file:      File,
            val bytes:     ByteArray,
            val superName: String?,
            val methods:   Set<String>          // "name()descriptor" — declared methods only
        )

        val classMap = mutableMapOf<String, ClassInfo>()
        outputDir.walkTopDown().filter { it.isFile && it.extension == "class" }.forEach { f ->
            val bytes = f.readBytes()
            val cr    = ClassReader(bytes)
            val methods = mutableSetOf<String>()
            cr.accept(object : ClassVisitor(ASM9) {
                override fun visitMethod(
                    access: Int, name: String, descriptor: String,
                    signature: String?, exceptions: Array<out String>?
                ): MethodVisitor? { methods += "$name$descriptor"; return null }
            }, ClassReader.SKIP_CODE)
            classMap[cr.className] = ClassInfo(f, bytes, cr.superName, methods)
        }

        if (classMap.isEmpty()) return

        // ── Step 2: helpers ───────────────────────────────────────────────────
        fun isGameSubclass(name: String?): Boolean {
            if (name == null || name == "java/lang/Object") return false
            if (name == "com/badlogic/gdx/Game") return true
            return isGameSubclass(classMap[name]?.superName)
        }

        val gameClasses = classMap.filterValues { isGameSubclass(it.superName) }
        if (gameClasses.isEmpty()) return

        // A leaf has no other game-hierarchy class directly extending it.
        val leafClasses = gameClasses.keys.filter { cls ->
            gameClasses.keys.none { other -> other != cls && classMap[other]?.superName == cls }
        }

        // ── Step 3: patch create() in every leaf ──────────────────────────────
        for (leafClass in leafClasses) {
            val info   = classMap[leafClass]!!
            val reader = ClassReader(info.bytes)
            val writer = ClassWriter(reader, ClassWriter.COMPUTE_MAXS)
            val found  = booleanArrayOf(false)

            reader.accept(object : ClassVisitor(ASM9, writer) {
                override fun visitMethod(
                    access: Int, name: String, descriptor: String,
                    signature: String?, exceptions: Array<out String>?
                ): MethodVisitor {
                    val mv = super.visitMethod(access, name, descriptor, signature, exceptions)
                    if (name == "create" && descriptor == "()V") {
                        found[0] = true
                        return object : MethodVisitor(ASM9, mv) {
                            override fun visitCode() {
                                super.visitCode()
                                emitWrapperInstall(mv, filesWrapperName, audioWrapperName)
                            }
                        }
                    }
                    return mv
                }

                override fun visitEnd() {
                    if (!found[0]) {
                        // create() not declared in leaf — synthesise one that installs
                        // wrappers and then delegates to the superclass implementation.
                        val superName = info.superName ?: "com/badlogic/gdx/Game"
                        val mv = writer.visitMethod(ACC_PUBLIC, "create", "()V", null, null)
                        mv.visitCode()
                        emitWrapperInstall(mv, filesWrapperName, audioWrapperName)
                        mv.visitVarInsn(ALOAD, 0)
                        mv.visitMethodInsn(INVOKESPECIAL, superName, "create", "()V", false)
                        mv.visitInsn(RETURN)
                        mv.visitMaxs(0, 0)
                        mv.visitEnd()
                    }
                    super.visitEnd()
                }
            }, 0)

            info.file.writeBytes(writer.toByteArray())
        }

        // ── Step 4: patch resume() in every leaf ─────────────────────────────
        // Re-read files from disk: Step 3 may have modified them.
        for (leafClass in leafClasses) {
            val info   = classMap[leafClass]!!
            val reader = ClassReader(info.file.readBytes())
            val writer = ClassWriter(reader, ClassWriter.COMPUTE_MAXS)
            val found  = booleanArrayOf(false)

            reader.accept(object : ClassVisitor(ASM9, writer) {
                override fun visitMethod(
                    access: Int, name: String, descriptor: String,
                    signature: String?, exceptions: Array<out String>?
                ): MethodVisitor {
                    val mv = super.visitMethod(access, name, descriptor, signature, exceptions)
                    if (name == "resume" && descriptor == "()V") {
                        found[0] = true
                        return object : MethodVisitor(ASM9, mv) {
                            override fun visitCode() {
                                super.visitCode()
                                emitWrapperInstall(mv, filesWrapperName, audioWrapperName)
                            }
                        }
                    }
                    return mv
                }

                override fun visitEnd() {
                    if (!found[0]) {
                        // Synthesise resume() — reinstalls wrappers after Android's onResume()
                        // resets Gdx.audio / Gdx.files, then calls the inherited implementation.
                        val superName = info.superName ?: "com/badlogic/gdx/Game"
                        val mv = writer.visitMethod(ACC_PUBLIC, "resume", "()V", null, null)
                        mv.visitCode()
                        emitWrapperInstall(mv, filesWrapperName, audioWrapperName)
                        mv.visitVarInsn(ALOAD, 0)
                        mv.visitMethodInsn(INVOKESPECIAL, superName, "resume", "()V", false)
                        mv.visitInsn(RETURN)
                        mv.visitMaxs(0, 0)
                        mv.visitEnd()
                    }
                    super.visitEnd()
                }
            }, 0)

            info.file.writeBytes(writer.toByteArray())
        }
    }

    /**
     * Emits the two-wrapper install sequence into [mv]:
     *   Gdx.files = new [filesWrapperName](Gdx.files)
     *   Gdx.audio = new [audioWrapperName](Gdx.audio)
     *
     * Called at the top of both create()V and resume()V so that the wrappers survive
     * Android's onResume() reset of Gdx.audio / Gdx.files.
     */
    private fun emitWrapperInstall(mv: MethodVisitor, filesWrapperName: String, audioWrapperName: String) {
        // Android may reset each global independently on resume; other backends keep them.
        // Guard each install separately so a retained wrapper is never nested while a reset
        // backend still gets wrapped.
        val filesAlreadyWrapped = Label()
        mv.visitFieldInsn(GETSTATIC, "com/badlogic/gdx/Gdx", "files", "Lcom/badlogic/gdx/Files;")
        mv.visitTypeInsn(INSTANCEOF, filesWrapperName)
        mv.visitJumpInsn(IFNE, filesAlreadyWrapped)
        mv.visitTypeInsn(NEW, filesWrapperName)
        mv.visitInsn(DUP)
        mv.visitFieldInsn(GETSTATIC, "com/badlogic/gdx/Gdx", "files", "Lcom/badlogic/gdx/Files;")
        mv.visitMethodInsn(INVOKESPECIAL, filesWrapperName, "<init>", "(Lcom/badlogic/gdx/Files;)V", false)
        mv.visitFieldInsn(PUTSTATIC, "com/badlogic/gdx/Gdx", "files", "Lcom/badlogic/gdx/Files;")
        mv.visitLabel(filesAlreadyWrapped)
        mv.visitFrame(F_SAME, 0, null, 0, null)

        val audioAlreadyWrapped = Label()
        mv.visitFieldInsn(GETSTATIC, "com/badlogic/gdx/Gdx", "audio", "Lcom/badlogic/gdx/Audio;")
        mv.visitTypeInsn(INSTANCEOF, audioWrapperName)
        mv.visitJumpInsn(IFNE, audioAlreadyWrapped)
        // Gdx.audio = new CryptorAudioWrapper(Gdx.audio)
        // Intercepts newSound/newMusic to avoid ClassCastException on Android
        // (DefaultAndroidAudio casts FileHandle → AndroidFileHandle).
        mv.visitTypeInsn(NEW, audioWrapperName)
        mv.visitInsn(DUP)
        mv.visitFieldInsn(GETSTATIC, "com/badlogic/gdx/Gdx", "audio", "Lcom/badlogic/gdx/Audio;")
        mv.visitMethodInsn(INVOKESPECIAL, audioWrapperName, "<init>", "(Lcom/badlogic/gdx/Audio;)V", false)
        mv.visitFieldInsn(PUTSTATIC, "com/badlogic/gdx/Gdx", "audio", "Lcom/badlogic/gdx/Audio;")
        mv.visitLabel(audioAlreadyWrapped)
        mv.visitFrame(F_SAME, 0, null, 0, null)
    }

    // -----------------------------------------------------------------------
    // Exclusion helper
    // -----------------------------------------------------------------------
    private fun isExcluded(internalName: String, extra: List<String>): Boolean {
        if (builtinExclusions.any { internalName.startsWith(it) }) return true
        if (extra.any { internalName.startsWith(it) }) return true
        return false
    }
}
