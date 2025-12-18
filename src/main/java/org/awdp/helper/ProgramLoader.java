package org.awdp.helper;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;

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
    private Project project;

    public ProgramLoader(File binary) {
        this.binary = binary;
    }

    public Program loadProgram() throws Exception {
        File tempDir = Files.createTempDirectory("dangling-uaf-ghidra").toFile();
        ProjectLocator locator = new ProjectLocator(tempDir.getAbsolutePath(), "tempProject");
        // creates a transient headless project that lives under the temp directory
        DefaultProjectManager projectManager = new DefaultProjectManager() { };
        project = projectManager.createProject(locator, null, true);
        ProjectData data = project.getProjectData();
        DomainFolder root = data.getRootFolder();

        MessageLog log = new MessageLog();
        LoadResults<Program> results =
                AutoImporter.importByUsingBestGuess(binary, project, root.getPathname(), null, log, TaskMonitor.DUMMY);
        Program program = results.getPrimaryDomainObject();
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
        if (project != null) {
            project.close();
        }
    }
}
