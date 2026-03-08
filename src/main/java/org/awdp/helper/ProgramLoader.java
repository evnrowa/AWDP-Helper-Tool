package org.awdp.helper;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;

import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.project.DefaultProjectManager;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.InvalidNameException;
import ghidra.util.task.TaskMonitor;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.importer.AutoImporter;
import ghidra.app.util.opinion.LoadResults;

/**
 * Imports an ELF file into a temporary Ghidra project and returns the Program.
 */
public class ProgramLoader {

    private final File binary;
    private final Object consumer = new Object();
    private Project project;
    private LoadResults<Program> loadResults;
    private Program program;
    private File tempDir;

    public ProgramLoader(File binary) {
        this.binary = binary;
    }

    public Program loadProgram() throws Exception {
        tempDir = Files.createTempDirectory("dangling-uaf-ghidra").toFile();
        ProjectLocator locator = new ProjectLocator(tempDir.getAbsolutePath(), "tempProject");
        // creates a transient headless project that lives under the temp directory
        DefaultProjectManager projectManager = new DefaultProjectManager() { };
        project = projectManager.createProject(locator, null, true);
        ProjectData data = project.getProjectData();
        DomainFolder root = data.getRootFolder();

        MessageLog log = new MessageLog();
        loadResults = AutoImporter.importByUsingBestGuess(binary, project, root.getPathname(), null, log, TaskMonitor.DUMMY);
        program = loadResults.getPrimaryDomainObject(consumer);
        Msg.info(this, "Imported program: " + program.getName());
        analyzeProgram(program);
        return program;
    }

    private void analyzeProgram(Program program) throws DuplicateNameException, InvalidNameException, IOException {
        // Quick analysis pass to populate function bodies/types so the decompiler has context.
        int tx = program.startTransaction("dangling-uaf-analysis");
        try {
            FlatProgramAPI api = new FlatProgramAPI(program);
            api.analyzeAll(program);
        } finally {
            program.endTransaction(tx, true);
        }
    }

    public void close() {
        if (loadResults != null) {
            try {
                loadResults.release(consumer);
            } catch (Throwable ignored) {
                // Best-effort cleanup.
            }
            try {
                loadResults.close();
            } catch (Throwable ignored) {
                // Best-effort cleanup.
            }
            loadResults = null;
            program = null;
        } else if (program != null) {
            try {
                program.release(consumer);
            } catch (Throwable ignored) {
                // Best-effort cleanup.
            }
            program = null;
        }
        if (project != null) {
            try {
                project.close();
            } finally {
                project = null;
            }
        }
        if (tempDir != null) {
            try {
                Files.walk(tempDir.toPath())
                        .sorted(Comparator.reverseOrder())
                        .map(Path::toFile)
                        .forEach(File::delete);
            } catch (IOException ignored) {
                // Temp cleanup is best-effort.
            } finally {
                tempDir = null;
            }
        }
    }
}
