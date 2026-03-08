package org.awdp.helper.ui;
import org.awdp.helper.analysis.heap.PointeeLayoutGuess;
import org.awdp.helper.evidence.*;

import org.awdp.helper.*;
import org.awdp.helper.types.ApiKind;

import javax.swing.BorderFactory;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.JPanel;
import javax.swing.RowSorter;
import javax.swing.UIManager;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Font;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Read-only GUI panel to visualize analysis-only heap facts.
 *
 * <p>UI must NOT modify facts or trigger re-analysis.
 */
public final class HeapFactsPanel extends JPanel {

    private final FactsTableModel model;
    private final JTable table;
    private final JTextArea details;

    public HeapFactsPanel(List<HeapFact> facts) {
        super(new BorderLayout(8, 8));
        setOpaque(false);

        List<HeapFact> snapshot;
        if (facts == null || facts.isEmpty()) {
            snapshot = List.of();
        } else {
            snapshot = Collections.unmodifiableList(new ArrayList<>(facts));
        }

        this.model = new FactsTableModel(snapshot);
        this.table = new JTable(model);
        this.details = new JTextArea();

        configureTable();
        configureDetails();

        JScrollPane tableScroll = new JScrollPane(table);
        styleScrollPane(tableScroll, true);

        JScrollPane detailsScroll = new JScrollPane(details);
        styleScrollPane(detailsScroll, false);

        JSplitPane split = new JSplitPane(
                JSplitPane.VERTICAL_SPLIT,
            tableScroll,
            detailsScroll);
        split.setResizeWeight(0.70);
        split.setBorder(null);

        add(split, BorderLayout.CENTER);

        if (snapshot.isEmpty()) {
            details.setText("No heap facts.");
        }

        if (!snapshot.isEmpty()) {
            table.setRowSelectionInterval(0, 0);
            showDetailsForSelectedRow();
        }
    }

    public static List<HeapFact> buildFacts(AnalysisContext ctx) {
        if (ctx == null) {
            return List.of();
        }

        List<CallsiteFact> callsites = ctx.getHeapCallsiteFacts();
        List<FunctionRoleFacts> functionFacts = ctx.getHeapFunctionRoleFacts();
        List<GuardFacts> guardFacts = ctx.getHeapGuardFacts();
        List<LayoutGuess> layoutGuesses = ctx.getHeapLayoutGuesses();
        List<PointeeLayoutGuess> pointeeLayoutGuesses = ctx.getHeapPointeeLayoutGuesses();
        List<SemanticClosureResult> closureResults = ctx.getHeapClosureResults();

        Map<String, List<CallsiteFact>> callsitesByFn = new HashMap<>();
        for (CallsiteFact cf : callsites) {
            if (cf == null || cf.caller == null) {
                continue;
            }
            callsitesByFn.computeIfAbsent(fnKey(cf.caller), k -> new ArrayList<>()).add(cf);
        }

        Map<String, GuardFacts> guardByFnRegistry = new HashMap<>();
        for (GuardFacts gf : guardFacts) {
            if (gf == null || gf.function == null || gf.registry == null) {
                continue;
            }
            guardByFnRegistry.put(fnKey(gf.function) + "|" + registryKey(gf.registry), gf);
        }

        Map<String, LayoutGuess> layoutByRegistry = new HashMap<>();
        for (LayoutGuess lg : layoutGuesses) {
            if (lg == null || lg.registry == null) {
                continue;
            }
            layoutByRegistry.put(registryKey(lg.registry), lg);
        }

        Map<String, PointeeLayoutGuess> pointeeLayoutByRegistry = new HashMap<>();
        for (PointeeLayoutGuess lg : pointeeLayoutGuesses) {
            if (lg == null || lg.registry == null) {
                continue;
            }
            pointeeLayoutByRegistry.put(registryKey(lg.registry), lg);
        }

        Map<String, SemanticClosureResult> closureByRegistry = new HashMap<>();
        for (SemanticClosureResult r : closureResults) {
            if (r == null || r.registry == null) {
                continue;
            }
            closureByRegistry.put(registryKey(r.registry), r);
        }

        List<HeapFact> out = new ArrayList<>();

        for (FunctionRoleFacts frf : functionFacts) {
            if (frf == null || frf.fn == null || frf.hits == null) {
                continue;
            }
            String fnK = fnKey(frf.fn);
            List<CallsiteFact> fnCallsites = callsitesByFn.getOrDefault(fnK, List.of());

            for (FunctionRoleFacts.RoleHit hit : frf.hits) {
                if (hit == null) {
                    continue;
                }
                HeapRegistry reg = hit.registry();
                String regK = reg != null ? registryKey(reg) : "?";
                GuardFacts gf = (reg != null) ? guardByFnRegistry.get(fnK + "|" + regK) : null;
                LayoutGuess lg = (reg != null) ? layoutByRegistry.get(regK) : null;
                PointeeLayoutGuess plg = (reg != null) ? pointeeLayoutByRegistry.get(regK) : null;
                SemanticClosureResult cl = (reg != null) ? closureByRegistry.get(regK) : null;

                CallsiteFact matchedCallsite = matchCallsiteForHit(hit, fnCallsites);

                out.add(buildOne(hit, frf.fn, matchedCallsite, gf, lg, plg, cl));
            }
        }

        return Collections.unmodifiableList(out);
    }

    private void configureTable() {
        table.setFillsViewportHeight(true);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);

        table.setRowHeight(24);
        table.setShowVerticalLines(false);
        table.setShowHorizontalLines(true);
        table.setIntercellSpacing(new Dimension(0, 1));

        if (table.getTableHeader() != null) {
            table.getTableHeader().setReorderingAllowed(false);
            table.getTableHeader().setFont(table.getTableHeader().getFont().deriveFont(Font.BOLD));
            Color headerBg = UIManager.getColor("TableHeader.background");
            if (headerBg != null) {
                table.getTableHeader().setBackground(headerBg);
            }
        }

        // Apply a consistent padded renderer for all string cells.
        DefaultTableCellRenderer padded = new PaddedCellRenderer();
        for (int i = 0; i < model.getColumnCount(); i++) {
            table.getColumnModel().getColumn(i).setCellRenderer(padded);
        }

        TableRowSorter<FactsTableModel> sorter = new TableRowSorter<>(model);
        for (int i = 0; i < model.getColumnCount(); i++) {
            sorter.setComparator(i, Comparator.nullsLast(String::compareTo));
        }
        table.setRowSorter(sorter);

        // Default sort: role, then function.
        List<RowSorter.SortKey> keys = new ArrayList<>();
        keys.add(new RowSorter.SortKey(0, javax.swing.SortOrder.ASCENDING));
        keys.add(new RowSorter.SortKey(2, javax.swing.SortOrder.ASCENDING));
        sorter.setSortKeys(keys);
        sorter.sort();

        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showDetailsForSelectedRow();
            }
        });

        table.getColumnModel().getColumn(0).setPreferredWidth(70);   // Role
        table.getColumnModel().getColumn(1).setPreferredWidth(220);  // Risk hints
        table.getColumnModel().getColumn(2).setPreferredWidth(170);  // Function
        table.getColumnModel().getColumn(3).setPreferredWidth(120);  // Callsite
        table.getColumnModel().getColumn(4).setPreferredWidth(90);   // API
        table.getColumnModel().getColumn(5).setPreferredWidth(110);  // Registry
        table.getColumnModel().getColumn(6).setPreferredWidth(220);  // Struct
        table.getColumnModel().getColumn(7).setPreferredWidth(260);  // Idx
        table.getColumnModel().getColumn(8).setPreferredWidth(90);   // Loop
        table.getColumnModel().getColumn(9).setPreferredWidth(90);   // Evidence
    }

    private void configureDetails() {
        details.setEditable(false);
        details.setLineWrap(true);
        details.setWrapStyleWord(true);
        details.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        details.setText("Select a row to view details.");

        Color bg = UIManager.getColor("TextArea.background");
        if (bg != null) {
            details.setBackground(bg);
        }
        Color fg = UIManager.getColor("TextArea.foreground");
        if (fg != null) {
            details.setForeground(fg);
        }
        details.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
    }

    private void showDetailsForSelectedRow() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            details.setText("Select a row to view details.");
            return;
        }
        int modelRow = table.convertRowIndexToModel(viewRow);
        HeapFact row = model.getFactAt(modelRow);
        if (row == null) {
            details.setText("");
            return;
        }
        details.setText(row.details != null ? row.details : "");
        details.setCaretPosition(0);
    }

    private static void styleScrollPane(JScrollPane sp, boolean isTable) {
        if (sp == null) {
            return;
        }
        sp.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(resolveBorderColor()),
                BorderFactory.createEmptyBorder(0, 0, 0, 0)));

        if (sp.getViewport() != null) {
            sp.getViewport().setOpaque(true);
            Color bg = UIManager.getColor(isTable ? "Table.background" : "TextArea.background");
            if (bg != null) {
                sp.getViewport().setBackground(bg);
            }
        }
    }

    private static Color resolveBorderColor() {
        Color c = UIManager.getColor("Separator.foreground");
        if (c == null) {
            c = UIManager.getColor("controlShadow");
        }
        if (c == null) {
            c = Color.LIGHT_GRAY;
        }
        return c;
    }

    private static final class PaddedCellRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table,
                                                       Object value,
                                                       boolean isSelected,
                                                       boolean hasFocus,
                                                       int row,
                                                       int column) {
            super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            setBorder(BorderFactory.createEmptyBorder(2, 8, 2, 8));
            return this;
        }
    }

    public static final class HeapFact {
        public final String role;
        public final String function;
        public final String callsite;
        public final String api;
        public final String registry;
        public final String structPreview;
        public final String idx;
        public final String loop;
        public final String evidence;
        public final List<String> riskHints;
        public final String details;

        HeapFact(String role,
                 String function,
                 String callsite,
                 String api,
                 String registry,
                 String structPreview,
                 String idx,
                 String loop,
                 String evidence,
                 List<String> riskHints,
                 String details) {
            this.role = role != null ? role : "";
            this.function = function != null ? function : "";
            this.callsite = callsite != null ? callsite : "";
            this.api = api != null ? api : "";
            this.registry = registry != null ? registry : "";
            this.structPreview = structPreview != null ? structPreview : "";
            this.idx = idx != null ? idx : "";
            this.loop = loop != null ? loop : "";
            this.evidence = evidence != null ? evidence : "";
            this.riskHints = riskHints != null ? List.copyOf(riskHints) : List.of();
            this.details = details != null ? details : "";
        }

        public String riskHintsDisplay() {
            if (riskHints == null || riskHints.isEmpty()) {
                return "";
            }
            StringBuilder sb = new StringBuilder();
            for (String h : riskHints) {
                if (h == null || h.isBlank()) {
                    continue;
                }
                if (!sb.isEmpty()) {
                    sb.append(' ');
                }
                sb.append('[').append(h).append(']');
            }
            return sb.toString();
        }
    }

    private static final class FactsTableModel extends AbstractTableModel {

        private static final String[] COLS = {
                "Role",
                "Risk hints",
                "Function",
                "Callsite",
                "API",
                "Registry",
                "Struct",
                "Idx",
                "Loop",
                "Evidence"
        };

        private final List<HeapFact> facts;

        FactsTableModel(List<HeapFact> facts) {
            this.facts = facts != null ? facts : List.of();
        }

        HeapFact getFactAt(int modelRow) {
            if (modelRow < 0 || modelRow >= facts.size()) {
                return null;
            }
            return facts.get(modelRow);
        }

        @Override
        public int getRowCount() {
            return facts.size();
        }

        @Override
        public int getColumnCount() {
            return COLS.length;
        }

        @Override
        public String getColumnName(int column) {
            return COLS[column];
        }

        @Override
        public Class<?> getColumnClass(int columnIndex) {
            return String.class;
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            HeapFact f = facts.get(rowIndex);
            if (f == null) {
                return "";
            }
            return switch (columnIndex) {
                case 0 -> f.role;
                case 1 -> f.riskHintsDisplay();
                case 2 -> f.function;
                case 3 -> f.callsite;
                case 4 -> f.api;
                case 5 -> f.registry;
                case 6 -> f.structPreview;
                case 7 -> f.idx;
                case 8 -> f.loop;
                case 9 -> f.evidence;
                default -> "";
            };
        }

        @Override
        public boolean isCellEditable(int rowIndex, int columnIndex) {
            return false;
        }
    }

    private static HeapFact buildOne(FunctionRoleFacts.RoleHit hit,
                                    ghidra.program.model.listing.Function fn,
                                    CallsiteFact matchedCallsite,
                                    GuardFacts gf,
                                    LayoutGuess lg,
                                    PointeeLayoutGuess plg,
                                    SemanticClosureResult cl) {
        String role = roleDisplay(hit);
        String fnDisplay = formatFunction(fn);
        String callsite = matchedCallsite != null && matchedCallsite.callsite != null
                ? matchedCallsite.callsite.toString()
                : "";
        String api = matchedCallsite != null && matchedCallsite.canonicalApi != null
                ? matchedCallsite.canonicalApi.name().toLowerCase()
                : apiFromHit(hit);

        String registry = "";
        if (hit.registry() != null) {
            String base = normalizeRegistryBaseName(hit.registry().baseName);
            if (!"?".equals(base)) {
                registry = "@" + base;
            }
        }

        String idx = String.valueOf(hit.idxExpr());
        if (hit.idxTransform() != null && hit.idxTransform().kind != null && hit.idxTransform().kind != IndexTransform.Kind.NONE) {
            idx = idx + " | transform=" + hit.idxTransform().kind;
        }

        boolean inLoop = hit.controlFlow() != null && hit.controlFlow().inLoop;
        int depth = hit.controlFlow() != null ? hit.controlFlow().loopDepth : 0;
        String loop = inLoop ? ("true/" + depth) : "false/0";

        String evidence = "";
        if (hit.evidenceQuality() != null && hit.evidenceQuality().confidence != null) {
            evidence = hit.evidenceQuality().confidence.name();
        }

        List<String> hints = deriveRiskHints(hit, gf, lg);
        String structPreview = deriveStructPreview(hit.registry(), lg, plg);

        StringBuilder d = new StringBuilder();
        d.append("heap_fact\n");
        d.append("role: ").append(hit.role()).append(" (display=").append(role).append(")\n");
        d.append("function: ").append(fnDisplay).append("\n");
        d.append("registry: ").append(registry.isEmpty() ? "?" : registry).append("\n");
        d.append("idxExpr: ").append(String.valueOf(hit.idxExpr())).append("\n");
        d.append("idxOrigin: ").append(String.valueOf(hit.idxOrigin())).append("\n");
        d.append("idxTransform: ").append(String.valueOf(hit.idxTransform())).append("\n");
        d.append("loop: ").append(inLoop).append(" depth=").append(depth).append("\n");
        d.append("evidence: ").append(String.valueOf(hit.evidenceQuality())).append("\n");
        if (matchedCallsite != null) {
            d.append("callsite: ").append(matchedCallsite.callsite).append("\n");
            d.append("api: ").append(matchedCallsite.canonicalApi).append(" kind=").append(matchedCallsite.kind).append("\n");
            if (matchedCallsite.rawSymbol != null && !matchedCallsite.rawSymbol.isBlank()) {
                d.append("rawSymbol: ").append(matchedCallsite.rawSymbol).append("\n");
            }
        } else {
            d.append("callsite: <unmatched>\n");
        }
        if (gf != null) {
            d.append("\n-- guardFacts --\n").append(gf.toString()).append("\n");
        }
        if (lg != null) {
            d.append("\n-- layoutGuess --\n").append(lg.toString()).append("\n");
            String inferredStruct = renderInferredStruct(lg, hit.registry());
            if (!inferredStruct.isBlank()) {
                d.append("\n-- inferredStruct --\n").append(inferredStruct);
            }
        }
        if (plg != null) {
            d.append("\n-- pointeeLayoutGuess --\n").append(plg.toString()).append("\n");
            String inferredPointeeStruct = renderPointeeStruct(plg);
            if (!inferredPointeeStruct.isBlank()) {
                d.append("\n-- inferredPointeeStruct --\n").append(inferredPointeeStruct);
            }
        }
        if (cl != null) {
            d.append("\n-- closure --\n");
            d.append("guardSource=").append(cl.guardSource)
                    .append(" effective=").append(cl.hasEffectiveGuard)
                    .append(" implicitKind=").append(cl.implicitKind)
                    .append(" sizeConsistency=").append(cl.sizeConsistency)
                    .append("\n");
        }
        if (!hints.isEmpty()) {
            d.append("\n-- riskHints (GUI-only) --\n");
            for (String h : hints) {
                d.append("- ").append(h).append("\n");
            }
        }

        return new HeapFact(role, fnDisplay, callsite, api, registry, structPreview, idx, loop, evidence, hints, d.toString());
    }

    private static String formatFunction(ghidra.program.model.listing.Function fn) {
        if (fn == null) {
            return "?";
        }
        String name = fn.getName() != null ? fn.getName() : "?";
        long entry = (fn.getEntryPoint() != null) ? fn.getEntryPoint().getOffset() : -1;
        return name + "@0x" + Long.toHexString(entry);
    }

    private static String fnKey(ghidra.program.model.listing.Function fn) {
        if (fn == null) {
            return "?";
        }
        long entry = (fn.getEntryPoint() != null) ? fn.getEntryPoint().getOffset() : -1;
        return (fn.getName() != null ? fn.getName() : "?") + "@" + entry;
    }

    private static String registryKey(HeapRegistry r) {
        if (r == null) {
            return "?";
        }
        String base = normalizeRegistryBaseName(r.baseName);
        long addr = (r.baseAddress != null) ? r.baseAddress.getOffset() : -1;
        return base + "@" + addr + ":" + r.entryKind + ":" + r.entryStride;
    }

    private static String normalizeRegistryBaseName(String baseName) {
        if (baseName == null || baseName.isBlank()) {
            return "?";
        }
        String b = baseName.trim();
        return b.startsWith("@") ? b.substring(1) : b;
    }

    private static String roleDisplay(FunctionRoleFacts.RoleHit hit) {
        if (hit == null || hit.role() == null) {
            return "";
        }
        // Spec expects WRITE instead of SHOW.
        if (hit.role() == FunctionRoleFacts.Role.SHOW) {
            return "WRITE";
        }
        return hit.role().name();
    }

    private static String apiFromHit(FunctionRoleFacts.RoleHit hit) {
        if (hit instanceof FunctionRoleFacts.AllocHit) {
            return "malloc";
        }
        if (hit instanceof FunctionRoleFacts.DeleteHit) {
            return "free";
        }
        if (hit instanceof FunctionRoleFacts.EditHit eh) {
            return eh.writeApi != null ? eh.writeApi.name().toLowerCase() : "write_mem";
        }
        if (hit instanceof FunctionRoleFacts.ShowHit sh) {
            return sh.outputApi != null ? sh.outputApi.name().toLowerCase() : "output";
        }
        return "";
    }

    private static String renderInferredStruct(LayoutGuess lg, HeapRegistry reg) {
        if (reg == null || reg.entryKind != HeapRegistry.EntryKind.DESCRIPTOR_STRUCT) {
            return "";
        }
        Long ptrHint = metadataLong(reg, HeapRegistry.META_DESCRIPTOR_PTR_OFFSET_HINT);
        Long sizeHint = metadataLong(reg, HeapRegistry.META_DESCRIPTOR_SIZE_OFFSET_HINT);
        boolean useHints = ptrHint != null && sizeHint != null &&
                (lg == null || !lg.isValid() || lg.confidence == LayoutGuess.Confidence.LOW || lg.sizeOffset == null);
        if (!useHints && (lg == null || !lg.isValid())) {
            return "";
        }

        List<InferredField> fields = new ArrayList<>();
        if (useHints) {
            fields.add(new InferredField(ptrHint, "void *", "ptr", "detector-derived pointer field hint"));
            fields.add(new InferredField(sizeHint, "size_t", "size", "detector-derived length field hint"));
        } else {
            fields.add(new InferredField(lg.ptrOffset.absoluteOffset, "void *", "ptr", "guessed pointer field"));
            if (lg.sizeOffset != null) {
                fields.add(new InferredField(lg.sizeOffset.absoluteOffset, "size_t", "size",
                        "guessed length field; consistency=" + lg.sizeConsistency));
            }
            if (lg.usedOffset != null) {
                fields.add(new InferredField(lg.usedOffset.absoluteOffset, "uint8_t", "used",
                        "guessed flag field; width uncertain"));
            }
        }
        fields.sort(Comparator.comparingLong(f -> f.offset));

        String structName = "guessed_" + sanitizeStructName(normalizeRegistryBaseName(reg.baseName)) + "_entry";
        StringBuilder sb = new StringBuilder();
        sb.append("kind: descriptor_struct\n");
        sb.append("confidence: ").append(useHints ? LayoutGuess.Confidence.LOW : lg.confidence).append("\n");
        sb.append("sizeConsistency: ").append(useHints ? LayoutGuess.SizeConsistency.WEAK_MATCH : lg.sizeConsistency).append("\n\n");
        sb.append("struct ").append(structName).append(" {\n");

        long cursor = 0;
        int padIndex = 0;
        for (InferredField field : fields) {
            long width = approximateFieldWidth(field.type);
            if (field.offset > cursor) {
                long pad = field.offset - cursor;
                sb.append("    /* +0x").append(hex(cursor)).append(" */ ")
                        .append("uint8_t pad_").append(padIndex++)
                        .append("[0x").append(Long.toHexString(pad)).append("];\n");
            }
            sb.append("    /* +0x").append(hex(field.offset)).append(" */ ")
                    .append(field.type).append(' ').append(field.name).append(';');
            if (field.comment != null && !field.comment.isBlank()) {
                sb.append("  /* ").append(field.comment).append(" */");
            }
            sb.append('\n');
            cursor = Math.max(cursor, field.offset + width);
        }
        sb.append("};\n");
        return sb.toString();
    }

    private static String renderPointeeStruct(PointeeLayoutGuess lg) {
        if (lg == null || !lg.isValid() || lg.registry == null || lg.registry.entryKind != HeapRegistry.EntryKind.PTR_ARRAY) {
            return "";
        }

        List<InferredField> fields = new ArrayList<>();
        int ptrIndex = 0;
        for (PointeeLayoutGuess.FieldGuess fg : lg.fields) {
            if (fg == null) {
                continue;
            }
            switch (fg.kind) {
                case PTR -> {
                    String name = ptrIndex == 0 ? "ptr" : "ptr_" + ptrIndex;
                    ptrIndex++;
                    fields.add(new InferredField(fg.absoluteOffset, "void *", name,
                            "guessed pointee field; observations=" + fg.observations));
                }
                case SIZE -> fields.add(new InferredField(fg.absoluteOffset, "size_t", "size",
                        "guessed length field; consistency=" + lg.sizeConsistency +
                                ", observations=" + fg.observations));
                case USED -> fields.add(new InferredField(fg.absoluteOffset, "uint8_t", "used",
                        "guessed flag field; width uncertain, observations=" + fg.observations));
            }
        }
        fields.sort(Comparator.comparingLong(f -> f.offset));
        if (fields.isEmpty()) {
            return "";
        }

        String structName = "guessed_" + sanitizeStructName(normalizeRegistryBaseName(lg.registry.baseName)) + "_pointee";
        StringBuilder sb = new StringBuilder();
        sb.append("kind: ptr_array_pointee\n");
        sb.append("confidence: ").append(lg.confidence).append("\n");
        sb.append("sizeConsistency: ").append(lg.sizeConsistency).append("\n");
        if (lg.objectSize != null) {
            sb.append("objectSize: 0x").append(Long.toHexString(lg.objectSize)).append("\n");
        }
        sb.append('\n');
        sb.append("struct ").append(structName).append(" {\n");

        long cursor = 0;
        int padIndex = 0;
        for (InferredField field : fields) {
            long width = approximateFieldWidth(field.type);
            if (field.offset > cursor) {
                long pad = field.offset - cursor;
                sb.append("    /* +0x").append(hex(cursor)).append(" */ ")
                        .append("uint8_t pad_").append(padIndex++)
                        .append("[0x").append(Long.toHexString(pad)).append("];\n");
            }
            sb.append("    /* +0x").append(hex(field.offset)).append(" */ ")
                    .append(field.type).append(' ').append(field.name).append(';');
            if (field.comment != null && !field.comment.isBlank()) {
                sb.append("  /* ").append(field.comment).append(" */");
            }
            sb.append('\n');
            cursor = Math.max(cursor, field.offset + width);
        }
        if (lg.objectSize != null && lg.objectSize > cursor) {
            long pad = lg.objectSize - cursor;
            sb.append("    /* +0x").append(hex(cursor)).append(" */ ")
                    .append("uint8_t tail_pad[0x").append(Long.toHexString(pad)).append("];\n");
        }
        sb.append("};\n");
        return sb.toString();
    }

    private static String deriveStructPreview(HeapRegistry reg, LayoutGuess lg, PointeeLayoutGuess plg) {
        if (plg != null && reg != null && reg.entryKind == HeapRegistry.EntryKind.PTR_ARRAY && plg.fields != null && !plg.fields.isEmpty()) {
            StringBuilder sb = new StringBuilder("pointee{");
            boolean needComma = false;
            if (plg.objectSize != null) {
                sb.append("sz=0x").append(Long.toHexString(plg.objectSize));
                needComma = true;
            }
            for (PointeeLayoutGuess.FieldGuess fg : plg.fields) {
                if (fg == null) {
                    continue;
                }
                if (needComma) {
                    sb.append(", ");
                }
                sb.append("+0x").append(Long.toHexString(fg.absoluteOffset))
                        .append(' ')
                        .append(fg.kind.name().toLowerCase());
                needComma = true;
            }
            sb.append('}');
            return sb.toString();
        }
        Long ptrHint = metadataLong(reg, HeapRegistry.META_DESCRIPTOR_PTR_OFFSET_HINT);
        Long sizeHint = metadataLong(reg, HeapRegistry.META_DESCRIPTOR_SIZE_OFFSET_HINT);
        boolean useHints = reg != null && reg.entryKind == HeapRegistry.EntryKind.DESCRIPTOR_STRUCT &&
                ptrHint != null && sizeHint != null &&
                (lg == null || !lg.isValid() || lg.confidence == LayoutGuess.Confidence.LOW || lg.sizeOffset == null);
        if (reg != null && reg.entryKind == HeapRegistry.EntryKind.DESCRIPTOR_STRUCT && (useHints || (lg != null && lg.isValid()))) {
            StringBuilder sb = new StringBuilder("entry{");
            long ptrOff = useHints ? ptrHint : lg.ptrOffset.absoluteOffset;
            Long sizeOff = useHints ? sizeHint : (lg.sizeOffset != null ? lg.sizeOffset.absoluteOffset : null);
            Long usedOff = useHints ? null : (lg.usedOffset != null ? lg.usedOffset.absoluteOffset : null);
            if (sizeOff != null && sizeOff < ptrOff) {
                sb.append("+0x").append(Long.toHexString(sizeOff)).append(" size");
                sb.append(", +0x").append(Long.toHexString(ptrOff)).append(" ptr");
            } else {
                sb.append("+0x").append(Long.toHexString(ptrOff)).append(" ptr");
                if (sizeOff != null) {
                    sb.append(", +0x").append(Long.toHexString(sizeOff)).append(" size");
                }
            }
            if (usedOff != null) {
                sb.append(", +0x").append(Long.toHexString(usedOff)).append(" used");
            }
            sb.append('}');
            return sb.toString();
        }
        return "";
    }

    private static Long metadataLong(HeapRegistry reg, String key) {
        if (reg == null || reg.metadata == null) {
            return null;
        }
        Object v = reg.metadata.get(key);
        if (v instanceof Number n) {
            return n.longValue();
        }
        return null;
    }

    private static long approximateFieldWidth(String type) {
        if (type == null) {
            return 1;
        }
        return switch (type) {
            case "void *", "size_t" -> 8;
            case "uint8_t" -> 1;
            default -> 1;
        };
    }

    private static String sanitizeStructName(String name) {
        if (name == null || name.isBlank() || "?".equals(name)) {
            return "heap";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char ch = name.charAt(i);
            if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                    (ch >= '0' && ch <= '9') || ch == '_') {
                sb.append(ch);
            } else {
                sb.append('_');
            }
        }
        return sb.isEmpty() ? "heap" : sb.toString();
    }

    private static String hex(long value) {
        return Long.toHexString(value);
    }

    private static final class InferredField {
        final long offset;
        final String type;
        final String name;
        final String comment;

        InferredField(long offset, String type, String name, String comment) {
            this.offset = offset;
            this.type = type;
            this.name = name;
            this.comment = comment;
        }
    }

    private static CallsiteFact matchCallsiteForHit(FunctionRoleFacts.RoleHit hit, List<CallsiteFact> fnCallsites) {
        if (hit == null || fnCallsites == null || fnCallsites.isEmpty()) {
            return null;
        }

        CanonicalApi preferred = null;
        ApiKind kind = null;

        if (hit instanceof FunctionRoleFacts.AllocHit) {
            kind = ApiKind.ALLOC;
        } else if (hit instanceof FunctionRoleFacts.DeleteHit) {
            kind = ApiKind.FREE;
        } else if (hit instanceof FunctionRoleFacts.EditHit eh) {
            kind = ApiKind.WRITE_MEM;
            preferred = eh.writeApi;
        } else if (hit instanceof FunctionRoleFacts.ShowHit sh) {
            kind = ApiKind.OUTPUT;
            preferred = sh.outputApi;
        }

        if (preferred != null) {
            for (CallsiteFact cf : fnCallsites) {
                if (cf != null && cf.canonicalApi == preferred) {
                    return cf;
                }
            }
        }
        if (kind != null) {
            for (CallsiteFact cf : fnCallsites) {
                if (cf != null && cf.kind == kind) {
                    return cf;
                }
            }
        }
        return null;
    }

    private static List<String> deriveRiskHints(FunctionRoleFacts.RoleHit hit, GuardFacts gf, LayoutGuess lg) {
        Set<String> hints = new LinkedHashSet<>();

        // DELETE 且 loop=true → DELETE_IN_LOOP
        if (hit != null && hit.role() == FunctionRoleFacts.Role.DELETE) {
            boolean inLoop = hit.controlFlow() != null && hit.controlFlow().inLoop;
            if (inLoop) {
                hints.add("DELETE_IN_LOOP");
            }
        }

        // idxGuard=PARTIAL / NONE
        if (gf != null && gf.idxGuard != null) {
            if (gf.idxGuard == GuardFacts.GuardStrength.PARTIAL) {
                hints.add("IDX_PARTIAL_GUARD");
            } else if (gf.idxGuard == GuardFacts.GuardStrength.NONE) {
                hints.add("IDX_NO_GUARD");
            }
        }

        // idxSigned=true
        if (gf != null && gf.idxSignedness == GuardFacts.IdxSignedness.SIGNED) {
            hints.add("IDX_SIGNED");
        }

        // transform=CAST
        if (hit != null && hit.idxTransform() != null && hit.idxTransform().kind == IndexTransform.Kind.CAST) {
            hints.add("IDX_TRANSFORM_CAST");
        }

        // sizeConsistency=WEAK_MATCH
        if (lg != null && lg.sizeConsistency == LayoutGuess.SizeConsistency.WEAK_MATCH) {
            hints.add("SIZE_FIELD_WEAK_MATCH");
        }

        // usedOffset exists but usedGuard=false
        if (lg != null && lg.usedOffset != null && (gf == null || gf.usedGuard == GuardFacts.GuardStrength.NONE)) {
            hints.add("USED_FLAG_NOT_ENFORCED");
        }

        // ptrOffset exists but ptrGuard=false
        if (lg != null && lg.ptrOffset != null && (gf == null || gf.ptrNonNullGuard == GuardFacts.GuardStrength.NONE)) {
            hints.add("PTR_GATE_MISSING");
        }

        return List.copyOf(hints);
    }
}
