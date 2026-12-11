// Analyze application bytecode without loading its classes in the JVM.
import com.ibm.wala.classLoader.JarFileModule;
import com.ibm.wala.classLoader.Language;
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

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.jar.JarFile;
import java.util.jar.Attributes;

class AseWala {
    public static void main(String[] args) throws Exception {
        if (Runtime.version().feature() != 21) {
            System.out.println("unsupported\trequires_jdk_21");
            return;
        }

        var entryClass = args[0];
        int affectedJar = Integer.parseInt(args[1]);
        int methodCount = Integer.parseInt(args[2]);
        List<JarFile> jars = new ArrayList<>();
        try {
            var scope = AnalysisScopeReader.instance.makeBasePrimordialScope(null);
            var classOwners = new HashMap<String, Integer>();
            for (int i = 3 + methodCount * 3; i < args.length; ++i) {
                int jarIndex = jars.size();
                var jar = new JarFile(args[i], false);
                jars.add(jar);
                var manifest = jar.getManifest();
                if (jar.isMultiRelease() || (manifest != null
                    && manifest.getMainAttributes().getValue(Attributes.Name.CLASS_PATH) != null)) {
                    System.out.println("unsupported\tmulti_release_or_manifest_classpath");
                    return;
                }
                var entries = jar.entries();
                while (entries.hasMoreElements()) {
                    var entry = entries.nextElement();
                    String name = entry.getName();
                    if (name.endsWith(".jar") || name.startsWith("BOOT-INF/") || name.startsWith("WEB-INF/")) {
                        System.out.println("unsupported\tnested_classes_or_jars");
                        return;
                    }
                    if (name.endsWith(".class") && !name.equals("module-info.class")
                        && classOwners.putIfAbsent(name, jarIndex) != null) {
                        System.out.println("unknown\tambiguous_class_definition");
                        return;
                    }
                }
                scope.addToScope(ClassLoaderReference.Application, new JarFileModule(jar));
            }

            if (!Integer.valueOf(0).equals(classOwners.get(entryClass + ".class"))) {
                System.out.println("unknown\tentrypoint_not_in_application");
                return;
            }
            var hierarchy = ClassHierarchyFactory.make(scope);
            var mains = Util.makeMainEntrypoints(hierarchy, "L" + entryClass);
            var roots = new ArrayList<Entrypoint>();
            mains.forEach(roots::add);
            if (roots.size() != 1) {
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
                    || declared == null || !declared.getReference().equals(method)) {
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
        } finally {
            for (var jar : jars) {
                jar.close();
            }
        }
    }
}
