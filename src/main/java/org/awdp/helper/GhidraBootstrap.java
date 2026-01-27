package org.awdp.helper;

import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.framework.protocol.ghidra.Handler;
import ghidra.util.Msg;
import java.io.File;
import java.net.URL;
import java.net.URLStreamHandler;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Starts Ghidra in headless mode so that we can use the normal APIs
 * without launching the GUI.
 */
public class GhidraBootstrap {

    public static synchronized void initializeHeadless() throws Exception {
        if (Application.isInitialized()) {
            return;
        }

        configureLogging();
        ensureGhidraUrlProtocolRegistered();

        File ghidraHome = resolveBundledGhidraHome();
        System.setProperty("ghidra.home", ghidraHome.getAbsolutePath());
        ensureGhidraClassSearchPath(ghidraHome.toPath());

        GhidraApplicationLayout layout = new GhidraApplicationLayout(ghidraHome);
        HeadlessGhidraApplicationConfiguration config = new HeadlessGhidraApplicationConfiguration();
        config.setInitializeLogging(true);
        Application.initializeApplication(layout, config);
        Msg.info(GhidraBootstrap.class, "Ghidra headless initialized");
    }

    private static void configureLogging() {
        String level = System.getProperty("awdp.ghidra.loglevel", "").trim();
        if (level.isEmpty()) {
            return;
        }
        try {
            URL cfg = GhidraBootstrap.class.getResource("/log4j2-awdp-lvl.xml");
            if (cfg != null) {
                System.setProperty("log4j.configurationFile", cfg.toString());
            }
        } catch (Throwable ignored) {
            // best-effort: fall back to Ghidra defaults
        }
    }

    private static void ensureGhidraUrlProtocolRegistered() {
        try {
            Handler.registerHandler();
        } catch (Throwable ignored) {
            // best-effort; URLStreamHandlerFactory below is the real fix when running under an isolated ClassLoader
        }

        try {
            URL.setURLStreamHandlerFactory(protocol -> {
                if (!"ghidra".equals(protocol)) {
                    return null;
                }
                URLStreamHandler handler = new Handler();
                return handler;
            });
        } catch (Error ignored) {
            // URLStreamHandlerFactory can only be set once per JVM
        }
    }

    /**
     * Ghidra's {@code ClassSearcher} discovers extension points (loaders/analyzers/etc.) by scanning
     * {@code java.class.path} and {@code java.class.path.ext}. Since this tool loads Ghidra via a
     * dedicated {@link java.net.URLClassLoader}, we must also expose Ghidra's jar paths through
     * {@code java.class.path.ext} so that {@code ClassSearcher} can find them.
     */
    private static void ensureGhidraClassSearchPath(Path ghidraHome) {
        try {
            String existing = System.getProperty("java.class.path.ext", "");
            if (!existing.isEmpty() && existing.contains(ghidraHome.toAbsolutePath().normalize().toString())) {
                return;
            }

            List<String> jarPaths = collectJarPaths(ghidraHome);
            if (jarPaths.isEmpty()) {
                return;
            }

            StringBuilder sb = new StringBuilder();
            if (existing != null && !existing.isBlank()) {
                sb.append(existing);
            }
            for (String p : jarPaths) {
                if (sb.length() > 0) {
                    sb.append(File.pathSeparator);
                }
                sb.append(p);
            }
            System.setProperty("java.class.path.ext", sb.toString());
        } catch (Throwable ignored) {
            // best-effort: if this fails, loader discovery may be incomplete
        }
    }

    private static List<String> collectJarPaths(Path ghidraHome) throws Exception {
        Set<String> unique = new LinkedHashSet<>();
        try (var stream = Files.walk(ghidraHome)) {
            stream
                    .filter(Files::isRegularFile)
                    .filter(p -> p.getFileName() != null && p.getFileName().toString().endsWith(".jar"))
                    .forEach(p -> unique.add(p.toAbsolutePath().normalize().toString()));
        }
        return new ArrayList<>(unique);
    }

    private static File resolveBundledGhidraHome() {
        // Required distributable layout:
        //   <tool_root>/lib/awdp-helper-tool-all.jar
        //   <tool_root>/ghidra/ghidra_xx/
        // Dev layout (repo):
        //   <repo>/ghidra/
        Path start = locateCodeSourcePath();
        if (Files.isRegularFile(start)) {
            start = start.getParent();
        }
        if (start == null) {
            start = Paths.get(".").toAbsolutePath().normalize();
        }

        Path cursor = start.toAbsolutePath().normalize();
        for (int i = 0; i < 10 && cursor != null; i++) {
            Path container = cursor.resolve("ghidra");
            File resolved = resolveInstallDirFromContainer(container);
            if (resolved != null) {
                return resolved;
            }
            cursor = cursor.getParent();
        }

        throw new IllegalStateException(
                "Bundled Ghidra directory not found. Expected <tool_root>/ghidra/ghidra_xx next to the executable.");
    }

    private static File resolveInstallDirFromContainer(Path ghidraContainerDir) {
        if (!Files.isDirectory(ghidraContainerDir)) {
            return null;
        }

        // Layout B: <root>/ghidra/
        if (Files.isRegularFile(ghidraContainerDir.resolve("Ghidra").resolve("application.properties"))) {
            return ghidraContainerDir.toFile();
        }

        // Layout A: <root>/ghidra/ghidra_xx/
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(ghidraContainerDir)) {
            for (Path p : ds) {
                if (!Files.isDirectory(p) || p.getFileName() == null) {
                    continue;
                }
                if (!p.getFileName().toString().startsWith("ghidra_")) {
                    continue;
                }
                if (Files.isRegularFile(p.resolve("Ghidra").resolve("application.properties"))) {
                    return p.toFile();
                }
            }
        } catch (Exception ignored) {
            // fall through
        }

        // Fallback: any subdir that looks like a Ghidra install.
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(ghidraContainerDir)) {
            for (Path p : ds) {
                if (!Files.isDirectory(p)) {
                    continue;
                }
                if (Files.isRegularFile(p.resolve("Ghidra").resolve("application.properties"))) {
                    return p.toFile();
                }
            }
        } catch (Exception ignored) {
            // fall through
        }

        return null;
    }

    private static Path locateCodeSourcePath() {
        try {
            URI uri = GhidraBootstrap.class.getProtectionDomain().getCodeSource().getLocation().toURI();
            return Paths.get(uri).toAbsolutePath().normalize();
        } catch (URISyntaxException | RuntimeException ignored) {
            return Paths.get(".").toAbsolutePath().normalize();
        }
    }
}
