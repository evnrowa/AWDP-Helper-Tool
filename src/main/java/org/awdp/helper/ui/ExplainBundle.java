package org.awdp.helper.ui;

import org.awdp.helper.*;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Debug-only container for explain entries. */
public final class ExplainBundle {
    public final List<ExplainEntry> entries;

    ExplainBundle(List<ExplainEntry> entries) {
        if (entries == null || entries.isEmpty()) {
            this.entries = Collections.emptyList();
        } else {
            this.entries = Collections.unmodifiableList(new ArrayList<>(entries));
        }
    }
}
