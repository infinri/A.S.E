// Exercise WALA against separately compiled first-party fixture bytecode.
import com.ibm.wala.classLoader.Language;
import com.ibm.wala.ipa.callgraph.AnalysisCacheImpl;
import com.ibm.wala.ipa.callgraph.AnalysisOptions;
import com.ibm.wala.ipa.callgraph.CallGraph;
import com.ibm.wala.ipa.callgraph.impl.Util;
import com.ibm.wala.ipa.cha.ClassHierarchyFactory;
import com.ibm.wala.classLoader.BinaryDirectoryTreeModule;
import com.ibm.wala.core.util.config.AnalysisScopeReader;
import com.ibm.wala.types.ClassLoaderReference;
import com.ibm.wala.types.MethodReference;

import java.nio.file.Path;
import javax.tools.ToolProvider;

class WalaCallGraph {
    private static final String FIXTURE = """
        public final class Fixture {
            public static void main(String[] args) { bridge(); }
            static void bridge() { Library.called(); }
        }
        final class Library {
            static void called() {}
            static void unused() {}
        }
        """;

    static MethodReference method(String owner, String name, String descriptor) {
        return MethodReference.findOrCreate(
            ClassLoaderReference.Application, "L" + owner,
            name, descriptor);
    }

    public static void main(String[] args) throws Exception {
        var source = Path.of(args[0]).resolve("Fixture.java");
        var classes = Path.of(args[0]).resolve("classes");
        java.nio.file.Files.writeString(source, FIXTURE);
        java.nio.file.Files.createDirectory(classes);
        int result = ToolProvider.getSystemJavaCompiler().run(
            null, null, null, "-proc:none", "-d", classes.toString(), source.toString());
        if (result != 0) {
            throw new IllegalStateException("Fixture compilation failed");
        }
        var scope = AnalysisScopeReader.instance.makeBasePrimordialScope(null);
        scope.addToScope(ClassLoaderReference.Application, new BinaryDirectoryTreeModule(classes.toFile()));
        var hierarchy = ClassHierarchyFactory.make(scope);
        var options = new AnalysisOptions(scope, Util.makeMainEntrypoints(hierarchy, "LFixture"));
        var builder = Util.makeZeroCFABuilder(Language.JAVA, options, new AnalysisCacheImpl(), hierarchy);
        CallGraph graph = builder.makeCallGraph(options, null);
        var main = method("Fixture", "main", "([Ljava/lang/String;)V");
        var bridge = method("Fixture", "bridge", "()V");
        var called = method("Library", "called", "()V");
        var unused = method("Library", "unused", "()V");
        boolean transitive = graph.getNodes(main).stream().anyMatch(root ->
            graph.getNodes(bridge).stream().anyMatch(intermediate ->
                graph.hasEdge(root, intermediate) &&
                graph.getNodes(called).stream().anyMatch(target -> graph.hasEdge(intermediate, target))));
        if (!transitive || hierarchy.resolveMethod(unused) == null || !graph.getNodes(unused).isEmpty()) {
            throw new IllegalStateException("Unexpected fixture call graph");
        }
        System.out.println("Fixture.main -> Fixture.bridge -> Library.called");
        System.out.println("Library.unused exists in bytecode and is absent from this entrypoint's call graph");
    }
}
