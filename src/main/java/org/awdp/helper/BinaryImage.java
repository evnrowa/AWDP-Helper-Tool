package org.awdp.helper;

import java.io.File;
import java.io.IOException;

/**
 * Mutable handle to the current binary being patched.
 *
 * <p>R1: the executor may update the current file it operates on, but must not mutate
 * selection/decision objects.
 */
public final class BinaryImage {

    private File currentFile;

    public BinaryImage(File currentFile) throws IOException {
        if (currentFile == null) {
            throw new IOException("missing binary image");
        }
        this.currentFile = currentFile;
    }

    public File file() {
        return currentFile;
    }

    void updateFile(File newFile) throws IOException {
        if (newFile == null) {
            throw new IOException("missing patched output");
        }
        this.currentFile = newFile;
    }
}
