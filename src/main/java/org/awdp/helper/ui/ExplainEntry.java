package org.awdp.helper.ui;

import org.awdp.helper.*;

import java.util.List;

/**
 * Debug-only explain entry.
 *
 * <p>Hard boundary:
 * <ul>
 *   <li>Must NOT participate in any analysis/selector/patch logic.</li>
 *   <li>Must NOT be treated as a stable interface.</li>
 *   <li>Must NOT leak into JSON/UI normal paths.</li>
 * </ul>
 */
public final class ExplainEntry {
    public final ExplainLevel level;
    public final String title;
    public final List<String> lines;

    public ExplainEntry(ExplainLevel level, String title, List<String> lines) {
        this.level = level;
        this.title = title;
        this.lines = lines;
    }
}
