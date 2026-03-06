package org.awdp.helper;

import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Distributable entry point.
 *
 * This class must NOT directly depend on Ghidra types. It locates the bundled
 * Ghidra installation directory next to the executable, builds an isolated
 * classloader containing Ghidra jars + this application, and then invokes the
 * real GUI main in {@code org.awdp.helper.ui.GuiMainApp}.
 */
public final class GuiMain {

    private static final String REAL_MAIN = "org.awdp.helper.ui.GuiMainApp";

    // Keep the loader alive for the lifetime of the process.
    // Do NOT close it right after invoking main(), because Swing initializes asynchronously.
    private static volatile URLClassLoader keepAliveLoader;

    private GuiMain() {
    }

    public static void main(String[] args) {
        try {
            launch(args);
        } catch (Throwable t) {
            t.printStackTrace();
            System.exit(1);
        }
    }

    private static void launch(String[] args) throws Exception {
        Path codeSource = locateCodeSource();
        Path toolRoot = locateToolRoot(codeSource);

        Path ghidraHome = resolveGhidraHome(toolRoot);
        System.setProperty("ghidra.home", ghidraHome.toAbsolutePath().normalize().toString());

        List<URL> urls = new ArrayList<>();
        urls.add(codeSource.toUri().toURL());
        urls.addAll(findJarUrls(ghidraHome));

        URLClassLoader ghidraLoader = new URLClassLoader(urls.toArray(new URL[0]), null);
        keepAliveLoader = ghidraLoader;
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                ghidraLoader.close();
            } catch (Exception ignored) {
                // ignore
            }
        }, "awdp-helper-tool-classloader-shutdown"));

        Thread.currentThread().setContextClassLoader(ghidraLoader);
        Class<?> real = Class.forName(REAL_MAIN, true, ghidraLoader);
        real.getMethod("main", String[].class).invoke(null, (Object) args);
    }

    private static Path resolveGhidraHome(Path toolRoot) {
        String explicitProp = System.getProperty("ghidra.home");
        if (explicitProp != null && !explicitProp.isBlank()) {
            Path explicit = Paths.get(explicitProp).toAbsolutePath().normalize();
            Path marker = explicit.resolve("Ghidra").resolve("application.properties");
            if (Files.isRegularFile(marker)) {
                return explicit;
            }
            if (Files.isDirectory(explicit)) {
                try {
                    return resolveBundledGhidraHome(explicit);
                } catch (Exception ignored) {
                    // fall through
                }
            }
        }

        String env = System.getenv("GHIDRA_HOME");
        if (env != null && !env.isBlank()) {
            Path explicit = Paths.get(env).toAbsolutePath().normalize();
            Path marker = explicit.resolve("Ghidra").resolve("application.properties");
            if (Files.isRegularFile(marker)) {
                return explicit;
            }
            if (Files.isDirectory(explicit)) {
                try {
                    return resolveBundledGhidraHome(explicit);
                } catch (Exception ignored) {
                    // fall through
                }
            }
        }

        return resolveBundledGhidraHome(toolRoot.resolve("ghidra"));
    }

    private static Path locateCodeSource() {
        try {
            URI uri = GuiMain.class.getProtectionDomain().getCodeSource().getLocation().toURI();
            Path p = Paths.get(uri).toAbsolutePath().normalize();
            if (Files.isDirectory(p)) {
                // Gradle/dev runs: points to classes directory.
                return p;
            }
            // Release: points to lib/awdp-helper-tool-all.jar
            return p;
        } catch (Exception e) {
            return Paths.get(".").toAbsolutePath().normalize();
        }
    }

    private static Path locateToolRoot(Path codeSource) {
        Path dir = Files.isDirectory(codeSource) ? codeSource : codeSource.getParent();
        if (dir == null) {
            return Paths.get(".").toAbsolutePath().normalize();
        }
        if (dir.getFileName() != null && "lib".equalsIgnoreCase(dir.getFileName().toString())) {
            Path parent = dir.getParent();
            if (parent != null) {
                return parent.toAbsolutePath().normalize();
            }
        }
        return dir.toAbsolutePath().normalize();
    }

    private static Path resolveBundledGhidraHome(Path ghidraContainerDir) {
        // Layout A (preferred): <root>/ghidra/ghidra_xx/
        // Layout B (dev/repo): <root>/ghidra/
        if (Files.isDirectory(ghidraContainerDir)) {
            Path direct = ghidraContainerDir.resolve("Ghidra").resolve("application.properties");
            if (Files.isRegularFile(direct)) {
                return ghidraContainerDir;
            }

            // Prefer a single ghidra_* directory.
            Path best = null;
            try (DirectoryStream<Path> ds = Files.newDirectoryStream(ghidraContainerDir)) {
                for (Path p : ds) {
                    if (!Files.isDirectory(p)) {
                        continue;
                    }
                    if (p.getFileName() == null) {
                        continue;
                    }
                    String name = p.getFileName().toString();
                    if (!name.startsWith("ghidra_")) {
                        continue;
                    }
                    Path marker = p.resolve("Ghidra").resolve("application.properties");
                    if (Files.isRegularFile(marker)) {
                        best = p;
                        break;
                    }
                }
            } catch (Exception ignored) {
                // fall through
            }
            if (best != null) {
                return best;
            }

            // Fallback: any subdir that looks like a Ghidra install.
            try (DirectoryStream<Path> ds = Files.newDirectoryStream(ghidraContainerDir)) {
                for (Path p : ds) {
                    if (!Files.isDirectory(p)) {
                        continue;
                    }
                    Path marker = p.resolve("Ghidra").resolve("application.properties");
                    if (Files.isRegularFile(marker)) {
                        return p;
                    }
                }
            } catch (Exception ignored) {
                // fall through
            }
        }

        throw new IllegalStateException(
                "Bundled Ghidra directory not found. Expected <tool_root>/ghidra/ghidra_xx (or <tool_root>/ghidra for dev)." +
                        " Found: " + ghidraContainerDir.toAbsolutePath().normalize());
    }

    private static List<URL> findJarUrls(Path ghidraHome) throws Exception {
        List<URL> urls = new ArrayList<>();
        try (var stream = Files.walk(ghidraHome)) {
            stream
                    .filter(Files::isRegularFile)
                    .filter(p -> p.getFileName() != null && p.getFileName().toString().endsWith(".jar"))
                    .sorted(Comparator.comparing(Path::toString))
                    .forEach(p -> {
                        try {
                            urls.add(p.toUri().toURL());
                        } catch (Exception ignored) {
                            // ignore bad entries
                        }
                    });
        }
        return urls;
    }
}
