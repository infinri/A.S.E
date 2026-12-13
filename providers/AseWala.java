// Analyze application bytecode without loading its classes in the JVM.
import com.ibm.wala.classLoader.JarFileModule;
import com.ibm.wala.classLoader.Language;
import com.ibm.wala.classLoader.ShrikeClass;
import com.ibm.wala.core.util.config.AnalysisScopeReader;
import com.ibm.wala.ipa.callgraph.AnalysisCacheImpl;
import com.ibm.wala.ipa.callgraph.AnalysisOptions;
import com.ibm.wala.ipa.callgraph.CGNode;
import com.ibm.wala.ipa.callgraph.Entrypoint;
import com.ibm.wala.ipa.callgraph.impl.DefaultEntrypoint;
import com.ibm.wala.ipa.callgraph.impl.Util;
import com.ibm.wala.ipa.cha.ClassHierarchyFactory;
import com.ibm.wala.types.ClassLoaderReference;
import com.ibm.wala.types.MethodReference;
import com.ibm.wala.util.graph.traverse.BFSPathFinder;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.zip.ZipFile;
import java.util.HashMap;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;
import java.util.jar.Attributes;

class AseWala {
    private static final long MAX_CLASS_BYTES = 256L * 1024 * 1024;
    private static final int MAX_ENTRIES = 100_000;

    private static class UnsupportedArchive extends IOException {
        UnsupportedArchive(String reason) {
            super(reason);
        }
    }

    private static JarFile runtimeJar(Path path) throws IOException {
        return new JarFile(path.toFile(), false, ZipFile.OPEN_READ, Runtime.version());
    }

    private static void validateArchive(JarFile jar, boolean boot) throws IOException {
        var names = new java.util.HashSet<String>();
        var entries = jar.entries();
        while (entries.hasMoreElements()) {
            String name = entries.nextElement().getName();
            if (!names.add(name)) {
                throw new UnsupportedArchive("duplicate_archive_entry");
            }
            if (name.startsWith("/") || name.contains("\\") || name.contains(":")
                || List.of(name.split("/")).contains("..") || List.of(name.split("/")).contains(".")) {
                throw new UnsupportedArchive("unsafe_archive_entry");
            }
            boolean nestedLibrary = boot && name.startsWith("BOOT-INF/lib/")
                && !name.substring("BOOT-INF/lib/".length()).contains("/");
            if ((name.endsWith(".jar") && !nestedLibrary)
                || (name.startsWith("BOOT-INF/") && !boot) || name.startsWith("WEB-INF/")) {
                throw new UnsupportedArchive("nested_classes_or_jars");
            }
            if (boot && name.endsWith(".class") && !name.startsWith("BOOT-INF/classes/")
                && !name.startsWith("org/springframework/boot/loader/")) {
                throw new UnsupportedArchive("unexpected_boot_root_class");
            }
        }
    }

    private static void visitManifestClasspath(int index,
                                               List<List<Integer>> references,
                                               List<Integer> ordered) throws IOException {
        if (ordered.contains(index)) {
            return;
        }
        if (ordered.size() != index) {
            throw new UnsupportedArchive("manifest_classpath_order_mismatch");
        }
        ordered.add(index);
        for (int dependency : references.get(index)) {
            visitManifestClasspath(dependency, references, ordered);
        }
    }

    private static Manifest readManifest(JarFile jar) throws IOException {
        var manifests = jar.stream().filter(entry -> entry.getName().equalsIgnoreCase(JarFile.MANIFEST_NAME))
            .limit(2).toList();
        if (manifests.size() > 1) {
            throw new UnsupportedArchive("ambiguous_archive_manifest");
        }
        if (manifests.isEmpty()) {
            return null;
        }
        var entry = manifests.get(0);
        if (entry.getSize() < 0 || entry.getSize() > 1024 * 1024) {
            throw new UnsupportedArchive("manifest_size_limit");
        }
        try (var input = jar.getInputStream(entry)) {
            byte[] bytes = input.readNBytes(1024 * 1024 + 1);
            if (bytes.length != entry.getSize()) {
                throw new UnsupportedArchive("invalid_manifest_size");
            }
            return new Manifest(new java.io.ByteArrayInputStream(bytes));
        }
    }

    private static boolean bootLauncher(Manifest manifest) {
        if (manifest == null) {
            return false;
        }
        var main = manifest.getMainAttributes().getValue(Attributes.Name.MAIN_CLASS);
        return "org.springframework.boot.loader.JarLauncher".equals(main)
            || "org.springframework.boot.loader.launch.JarLauncher".equals(main);
    }

    // Use the original staged dependency only after matching its full bytes
    // to the STORED nested entry. No nested archive is extracted or loaded.
    private static void verifyBootLibraries(JarFile jar, Manifest manifest, String entryClass,
                                            List<Path> libraries) throws IOException {
        var attributes = manifest.getMainAttributes();
        if (jar.isMultiRelease() || attributes.getValue(Attributes.Name.CLASS_PATH) != null
            || !entryClass.replace('/', '.').equals(attributes.getValue("Start-Class"))
            || jar.getJarEntry(attributes.getValue(Attributes.Name.MAIN_CLASS).replace('.', '/') + ".class") == null) {
            throw new UnsupportedArchive("unsupported_boot_launcher_configuration");
        }
        var nested = jar.stream().filter(entry -> entry.getName().startsWith("BOOT-INF/lib/")
            && entry.getName().endsWith(".jar")).toList();
        if (nested.size() != libraries.size()) {
            throw new UnsupportedArchive("unbound_boot_libraries");
        }

        var indexName = attributes.getValue("Spring-Boot-Classpath-Index");
        if (indexName != null && !indexName.equals("BOOT-INF/classpath.idx")) {
            throw new UnsupportedArchive("unsupported_boot_classpath_index_path");
        }
        var index = jar.getJarEntry("BOOT-INF/classpath.idx");
        if (index != null) {
            if (index.getSize() < 0 || index.getSize() > 64 * 1024) {
                throw new UnsupportedArchive("boot_classpath_index_size_limit");
            }
            try (var input = jar.getInputStream(index)) {
                var indexBytes = input.readNBytes(64 * 1024 + 1);
                if (indexBytes.length != index.getSize()) {
                    throw new UnsupportedArchive("invalid_boot_classpath_index_size");
                }
                var lines = new String(indexBytes, java.nio.charset.StandardCharsets.UTF_8).lines().toList();
                var byName = new HashMap<String, JarEntry>();
                for (var entry : nested) {
                    byName.put("- \"" + entry.getName() + "\"", entry);
                }
                var indexed = new ArrayList<JarEntry>();
                for (var line : lines) {
                    var entry = byName.remove(line);
                    if (entry == null) {
                        throw new UnsupportedArchive("invalid_boot_classpath_index");
                    }
                    indexed.add(entry);
                }
                if (!byName.isEmpty()) {
                    throw new UnsupportedArchive("incomplete_boot_classpath_index");
                }
                nested = indexed;
            }
        }

        for (int i = 0; i < nested.size(); i++) {
            var entry = nested.get(i);
            var library = libraries.get(i);
            if (entry.getMethod() != JarEntry.STORED || entry.getSize() != Files.size(library)) {
                throw new UnsupportedArchive("boot_library_mismatch");
            }
            try (var actual = jar.getInputStream(entry); var expected = Files.newInputStream(library)) {
                byte[] expectedBytes = new byte[8192];
                byte[] actualBytes = new byte[8192];
                for (int size; (size = expected.readNBytes(expectedBytes, 0, expectedBytes.length)) != 0;) {
                    if (actual.readNBytes(actualBytes, 0, size) != size
                        || !java.util.Arrays.equals(expectedBytes, 0, size, actualBytes, 0, size)) {
                        throw new UnsupportedArchive("boot_library_mismatch");
                    }
                }
                if (actual.read() != -1) {
                    throw new UnsupportedArchive("boot_library_mismatch");
                }
            }
        }
    }

    // Resolve only logical aliases for already verified artifacts. Never
    // open a manifest URL or file, even when it resolves inside staging.
    private static List<Integer> manifestClasspath(Manifest manifest, Path alias,
                                                   List<Path> aliases) throws IOException {
        var classpath = manifest == null ? null : manifest.getMainAttributes().getValue(Attributes.Name.CLASS_PATH);
        var dependencies = new ArrayList<Integer>();
        if (classpath == null || classpath.isBlank()) {
            return dependencies;
        }
        for (String item : classpath.trim().split("\\s+")) {
            try {
                var uri = URI.create(item);
                var path = uri.getPath();
                if (uri.isAbsolute() || uri.getRawAuthority() != null || uri.getRawQuery() != null
                    || uri.getRawFragment() != null || path == null || path.isEmpty()
                    || path.startsWith("/") || path.contains("\\") || path.contains(":")
                    || List.of(path.split("/")).contains("..") || !path.endsWith(".jar")) {
                    throw new UnsupportedArchive("unsupported_manifest_classpath_reference");
                }
                int index = aliases.indexOf(alias.getParent().resolve(path).normalize());
                if (index < 0) {
                    throw new UnsupportedArchive("unbound_manifest_classpath_reference");
                }
                dependencies.add(index);
            } catch (IllegalArgumentException e) {
                throw new UnsupportedArchive("invalid_manifest_classpath_reference");
            }
        }
        return dependencies;
    }

    // WALA's JarFileModule enumerates physical entries. Give it the effective
    // runtime view and hash the ordered logical names and selected class bytes.
    private static String writeRuntimeView(JarFile jar, Path path, int owner, String prefix,
                                           HashMap<String, Integer> classOwners,
                                           long[] remainingBytes) throws Exception {
        var digest = MessageDigest.getInstance("SHA-256");
        var entries = jar.versionedStream()
            .filter(entry -> entry.getName().endsWith(".class"))
            .filter(entry -> entry.getName().startsWith(prefix))
            .filter(entry -> !entry.getName().startsWith(prefix + "META-INF/"))
            .filter(entry -> !entry.getName().equals(prefix + "module-info.class"))
            .sorted(Comparator.comparing(JarEntry::getName)).toList();
        try (var output = new JarOutputStream(Files.newOutputStream(path))) {
            var buffer = new byte[8192];
            for (var entry : entries) {
                String name = entry.getName().substring(prefix.length());
                if (classOwners.putIfAbsent(name, owner) != null) {
                    throw new UnsupportedArchive("ambiguous_class_definition");
                }
                if (entry.getSize() < 0 || entry.getSize() > remainingBytes[0]) {
                    throw new UnsupportedArchive("class_bytes_limit");
                }
                var nameBytes = name.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                digest.update(java.nio.ByteBuffer.allocate(12).putInt(nameBytes.length)
                    .putLong(entry.getSize()).array());
                digest.update(nameBytes);
                output.putNextEntry(new JarEntry(name));
                try (var input = jar.getInputStream(entry)) {
                    long read = 0;
                    for (int size; (size = input.read(buffer)) != -1;) {
                        read += size;
                        if (read > entry.getSize()) {
                            throw new UnsupportedArchive("invalid_class_entry_size");
                        }
                        digest.update(buffer, 0, size);
                        output.write(buffer, 0, size);
                    }
                    if (read != entry.getSize()) {
                        throw new UnsupportedArchive("invalid_class_entry_size");
                    }
                    remainingBytes[0] -= read;
                }
                output.closeEntry();
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    public static void main(String[] args) throws Exception {
        if (Runtime.version().feature() != 21) {
            System.out.println("unsupported\trequires_jdk_21");
            return;
        }

        var entryClass = args[0];
        int affectedJar = Integer.parseInt(args[1]);
        int methodCount = Integer.parseInt(args[2]);
        List<JarFile> jars = new ArrayList<>();
        List<JarFileModule> modules = new ArrayList<>();
        List<Path> views = new ArrayList<>();
        try {
            var scope = AnalysisScopeReader.instance.makeBasePrimordialScope(null);
            var classOwners = new HashMap<String, Integer>();
            var runtimeViews = new ArrayList<String>();
            long[] remainingBytes = {MAX_CLASS_BYTES};
            var aliases = new ArrayList<Path>();
            var sources = new ArrayList<Path>();
            boolean boot = false;
            int artifactStart = 3 + methodCount * 3;
            for (int i = artifactStart; i < args.length; i += 2) {
                sources.add(Path.of(args[i]));
                var alias = Path.of(args[i + 1]).normalize();
                if (aliases.contains(alias)) {
                    throw new UnsupportedArchive("ambiguous_artifact_path");
                }
                aliases.add(alias);
            }
            var references = new ArrayList<List<Integer>>();
            for (int jarIndex = 0; jarIndex < sources.size(); jarIndex++) {
                var source = sources.get(jarIndex);
                var view = Files.createTempFile(source.getParent(), "ase-runtime-", ".jar");
                views.add(view);
                try (var jar = runtimeJar(source)) {
                    if (jar.size() > MAX_ENTRIES) {
                        throw new UnsupportedArchive("too_many_archive_entries");
                    }
                    var manifest = readManifest(jar);
                    if (jarIndex == 0) {
                        boot = bootLauncher(manifest);
                    }
                    boolean bootApplication = jarIndex == 0 && boot;
                    validateArchive(jar, bootApplication);
                    if (bootApplication) {
                        verifyBootLibraries(jar, manifest, entryClass, sources.subList(1, sources.size()));
                    }
                    var dependencies = manifestClasspath(manifest, aliases.get(jarIndex), aliases);
                    if (boot && !dependencies.isEmpty()) {
                        throw new UnsupportedArchive("manifest_classpath_inside_boot_archive");
                    }
                    references.add(dependencies);
                    runtimeViews.add(writeRuntimeView(jar, view, jarIndex,
                        bootApplication ? "BOOT-INF/classes/" : "", classOwners, remainingBytes));
                }
                var jar = new JarFile(view.toFile(), false);
                jars.add(jar);
                var module = new JarFileModule(jar);
                modules.add(module);
                scope.addToScope(ClassLoaderReference.Application, module);
            }
            var ordered = new ArrayList<Integer>();
            for (int i = 0; i < jars.size(); i++) {
                visitManifestClasspath(i, references, ordered);
            }
            String layout = boot ? "spring_boot_jar" :
                references.stream().anyMatch(dependencies -> !dependencies.isEmpty())
                    ? "manifest_classpath" : "ordered_jar_classpath";
            System.out.println("runtime_views\t" + layout + "\t" + String.join(",", runtimeViews));

            if (!Integer.valueOf(0).equals(classOwners.get(entryClass + ".class"))) {
                System.out.println("unknown\tentrypoint_not_in_application");
                return;
            }
            var hierarchy = ClassHierarchyFactory.make(scope);
            var mains = Util.makeMainEntrypoints(hierarchy, "L" + entryClass);
            var roots = new ArrayList<Entrypoint>();
            mains.forEach(roots::add);
            if (roots.size() != 1
                || !(roots.get(0).getMethod().getDeclaringClass() instanceof ShrikeClass rootClass)
                || !modules.get(0).equals(rootClass.getContainer())) {
                System.out.println("unknown\tentrypoint_not_resolved");
                return;
            }
            var initializer = roots.get(0).getMethod().getDeclaringClass().getClassInitializer();
            if (initializer != null) {
                roots.add(new DefaultEntrypoint(initializer, hierarchy));
            }
            var options = new AnalysisOptions(scope, roots);
            var builder = Util.makeZeroCFABuilder(Language.JAVA, options, new AnalysisCacheImpl(), hierarchy);
            var graph = builder.makeCallGraph(options, null);
            var entrypoints = graph.getEntrypointNodes();
            if (entrypoints.size() != roots.size()) {
                System.out.println("unknown\tentrypoint_not_resolved");
                return;
            }

            boolean allMappedMethodsResolved = true;
            boolean mappedNodeOutsideEntrypointPath = false;
            for (int index = 0; index < methodCount; ++index) {
                var owner = args[3 + index * 3];
                var name = args[4 + index * 3];
                var descriptor = args[5 + index * 3];
                var method = MethodReference.findOrCreate(ClassLoaderReference.Application, "L" + owner, name, descriptor);
                var declared = hierarchy.resolveMethod(method);
                if (!Integer.valueOf(affectedJar).equals(classOwners.get(owner + ".class"))
                    || declared == null || !declared.getReference().equals(method)
                    || !(declared.getDeclaringClass() instanceof ShrikeClass declaredClass)
                    || !modules.get(affectedJar).equals(declaredClass.getContainer())) {
                    allMappedMethodsResolved = false;
                    continue;
                }
                var destinations = graph.getNodes(method);
                for (var root : entrypoints) {
                    var path = new BFSPathFinder<CGNode>(graph, root, destinations::contains).find();
                    if (path != null) {
                        java.util.Collections.reverse(path);
                        System.out.println("reachable\t" + index);
                        for (var step : path) {
                            System.out.println(step.getMethod().getSignature());
                        }
                        return;
                    }
                }
                mappedNodeOutsideEntrypointPath |= !destinations.isEmpty();
            }
            // WALA models class initialization through synthetic nodes. A
            // mapped method present in that graph can lack a main-rooted path.
            if (mappedNodeOutsideEntrypointPath) {
                System.out.println("unknown\tmapped_method_outside_entrypoint_path");
                return;
            }
            // WALA contributes its synthetic root to the unresolved class set.
            // Any other missed resolution limits this graph's negative evidence.
            var syntheticRoot = graph.getFakeRootNode().getMethod().getDeclaringClass().getReference();
            var unresolved = hierarchy.getUnresolvedClasses().stream().anyMatch(type -> !type.equals(syntheticRoot));
            if (!allMappedMethodsResolved || unresolved) {
                System.out.println("unknown\tincomplete_method_or_class_resolution");
                return;
            }
            System.out.println("scoped_negative\tmapped_methods_absent_from_selected_entrypoint_graph");
        } catch (UnsupportedArchive e) {
            String status = e.getMessage().equals("ambiguous_class_definition") ? "unknown" : "unsupported";
            System.out.println(status + "\t" + e.getMessage());
        } finally {
            for (var jar : jars) {
                jar.close();
            }
            for (var view : views) {
                Files.deleteIfExists(view);
            }
        }
    }
}
