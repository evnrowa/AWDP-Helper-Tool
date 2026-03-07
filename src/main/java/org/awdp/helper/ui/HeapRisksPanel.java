package org.awdp.helper.ui;
import org.awdp.helper.evidence.*;
import org.awdp.helper.model.Finding;

import org.awdp.helper.*;
import org.awdp.helper.types.AnalysisMode;
import org.awdp.helper.types.FindingType;
import org.awdp.helper.types.NullWriteKind;
import org.awdp.helper.types.ProofResult;
import org.awdp.helper.types.Severity;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;

import javax.swing.BorderFactory;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.JPanel;
import javax.swing.JButton;
import javax.swing.JOptionPane;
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
import java.util.List;
import java.util.Map;

/**
 * Read-only GUI panel to visualize analysis-only heap findings.
 *
 * <p>UI must NOT modify findings or re-judge severity/type.
 */
public final class HeapRisksPanel extends JPanel {

    private final FindingsTableModel model;
    private final JTable table;
    private final JTextArea details;
    private final AnalysisContext ctx;

    public HeapRisksPanel(List<Finding> findings, AnalysisContext ctx) {
        super(new BorderLayout(8, 8));
        setOpaque(false);
        this.ctx = ctx;

        List<Finding> snapshot = Collections.unmodifiableList(filterVisibleFindings(findings));

        this.model = new FindingsTableModel(snapshot);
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

        JPanel top = new JPanel(new BorderLayout(6, 6));
        top.setOpaque(false);
        JButton solveBtn = new JButton("Solve (Full)");
        boolean enableSolve = ctx != null && ctx.config != null && ctx.config.analysisMode == AnalysisMode.FULL;
        solveBtn.setEnabled(enableSolve);
        solveBtn.addActionListener(e -> runFullSolve());
        top.add(solveBtn, BorderLayout.EAST);

        add(top, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);

        if (snapshot.isEmpty()) {
            details.setText("No heap findings.");
        }

        if (!snapshot.isEmpty()) {
            table.setRowSelectionInterval(0, 0);
            showDetailsForSelectedRow();
        }
    }

    private static List<Finding> filterVisibleFindings(List<Finding> findings) {
        if (findings == null || findings.isEmpty()) {
            return Collections.emptyList();
        }
        List<Finding> out = new ArrayList<>();
        for (Finding finding : findings) {
            if (finding == null || finding.severity == null) {
                continue;
            }
            if (finding.severity == Severity.INFO) {
                continue;
            }
            out.add(finding);
        }
        return out;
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

        TableRowSorter<FindingsTableModel> sorter = new TableRowSorter<>(model);
        sorter.setComparator(0, Comparator.comparingInt(HeapRisksPanel::severityRank));
        sorter.setComparator(1, Comparator.nullsLast(String::compareTo));
        sorter.setComparator(2, Comparator.nullsLast(String::compareTo));
        sorter.setComparator(3, Comparator.nullsLast(String::compareTo));
        sorter.setComparator(4, Comparator.nullsLast(String::compareTo));
        table.setRowSorter(sorter);

        // Default sort: severity (HIGH -> MED -> INFO), then function name.
        List<RowSorter.SortKey> keys = new ArrayList<>();
        keys.add(new RowSorter.SortKey(0, javax.swing.SortOrder.ASCENDING));
        keys.add(new RowSorter.SortKey(3, javax.swing.SortOrder.ASCENDING));
        sorter.setSortKeys(keys);
        sorter.sort();

        // Severity visual hint.
        table.getColumnModel().getColumn(0).setCellRenderer(new SeverityRenderer());

        // Consistent padding for other cells.
        DefaultTableCellRenderer padded = new PaddedCellRenderer();
        for (int i = 1; i < model.getColumnCount(); i++) {
            table.getColumnModel().getColumn(i).setCellRenderer(padded);
        }

        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showDetailsForSelectedRow();
            }
        });

        table.getColumnModel().getColumn(0).setPreferredWidth(70);
        table.getColumnModel().getColumn(1).setPreferredWidth(160);
        table.getColumnModel().getColumn(2).setPreferredWidth(110);
        table.getColumnModel().getColumn(3).setPreferredWidth(160);
        table.getColumnModel().getColumn(4).setPreferredWidth(340);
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
        Finding f = model.getFindingAt(modelRow);
        if (f == null) {
            details.setText("");
            return;
        }
        StringBuilder sb = new StringBuilder();
        sb.append("Function: ").append(f.fn != null ? f.fn.getName() : "unknown").append("\n");
        sb.append("Callsite: ").append(formatCallsite(f)).append("\n");
        if (f.explanation != null && !f.explanation.isBlank()) {
            sb.append("\n").append(f.explanation);
        }
        details.setText(sb.toString());
        details.setCaretPosition(0);
    }

    private void runFullSolve() {
        if (ctx == null || ctx.fullSolver == null) {
            JOptionPane.showMessageDialog(this, "Full solver is not available.", "Full Solve", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            JOptionPane.showMessageDialog(this, "Select a finding first.", "Full Solve", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        int modelRow = table.convertRowIndexToModel(viewRow);
        Finding f = model.getFindingAt(modelRow);
        if (f == null || f.type == null || f.registry == null || f.fn == null) {
            JOptionPane.showMessageDialog(this, "Invalid finding selection.", "Full Solve", JOptionPane.WARNING_MESSAGE);
            return;
        }
        if (f.type != FindingType.OOB_NULL_WRITE_POSSIBLE) {
            JOptionPane.showMessageDialog(this, "Full solve is currently supported for off-by-null findings only.",
                    "Full Solve", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        FunctionRoleFacts.EditHit hit = findEditHit(f);
        if (hit == null) {
            JOptionPane.showMessageDialog(this, "No matching edit hit found for this finding.",
                    "Full Solve", JOptionPane.WARNING_MESSAGE);
            return;
        }
        var hf = FunctionUtils.getHighFunction(f.fn);
        org.awdp.helper.solver.FullSolver.SolveResult res = null;
        var wrapperReq = buildWrapperSolveRequest(hf, hit);
        if (wrapperReq != null) {
            res = ctx.fullSolver.solveNullWrite(wrapperReq);
            if (res != null && res.proof == ProofResult.UNKNOWN) {
                res = null;
            }
        }
        if (res == null) {
            Integer lenIdx = hit.lenExpr != null ? UiAnalysisFacade.getParamIndex(hf, hit.lenExpr) : null;
            Integer bufIdx = null;
            if (hit.dstExpr != null) {
                var uDst = UiAnalysisFacade.unwrapTransparent(hit.dstExpr, 2);
                bufIdx = UiAnalysisFacade.getParamIndex(hf, uDst != null ? uDst : hit.dstExpr);
            }
            var req = new org.awdp.helper.solver.FullSolver.SolveRequest(
                    hf,
                    bufIdx != null ? bufIdx : -1,
                    lenIdx != null ? lenIdx : -1,
                    hit.lenExpr,
                    hit.nullWriteKind,
                    hit.nullWriteSource,
                    Map.of(),
                    hit.nullWriteProof);
            res = ctx.fullSolver.solveNullWrite(req);
        }
        StringBuilder sb = new StringBuilder();
        sb.append("Full solve result:\n");
        sb.append("Proof: ").append(res.proof).append("\n");
        if (res.exampleSize != null) {
            sb.append("Example size: ").append(res.exampleSize).append("\n");
        }
        if (res.examplePayload != null) {
            sb.append("Example payload: ").append(res.examplePayload).append("\n");
        }
        if (res.note != null && !res.note.isBlank()) {
            sb.append("Note: ").append(res.note).append("\n");
        }
        if (res.evidenceAddresses != null && !res.evidenceAddresses.isEmpty()) {
            sb.append("Evidence: ").append(formatEvidence(res.evidenceAddresses)).append("\n");
        }
        JOptionPane.showMessageDialog(this, sb.toString(), "Full Solve", JOptionPane.INFORMATION_MESSAGE);
    }

    private FunctionRoleFacts.EditHit findEditHit(Finding f) {
        if (ctx == null || f == null || f.fn == null || f.registry == null) {
            return null;
        }
        for (FunctionRoleFacts frf : ctx.getHeapFunctionRoleFacts()) {
            if (frf == null || frf.fn == null || !frf.fn.equals(f.fn)) {
                continue;
            }
            for (FunctionRoleFacts.RoleHit rh : frf.hits) {
                if (rh instanceof FunctionRoleFacts.EditHit eh) {
                    if (eh.registry != null && eh.registry.equals(f.registry)
                            && eh.nullWriteKind != NullWriteKind.NONE) {
                        return eh;
                    }
                }
            }
        }
        return null;
    }

    private org.awdp.helper.solver.FullSolver.SolveRequest buildWrapperSolveRequest(HighFunction callerHf,
                                                                                   FunctionRoleFacts.EditHit hit) {
        if (ctx == null || callerHf == null || hit == null || hit.callsite == null) {
            return null;
        }
        CallsiteFact cs = findCallsiteFact(hit.callsite);
        Function wrapperFn = FunctionUtils.resolveDirectCallTarget(callerHf, hit.callsite);
        if (wrapperFn == null) {
            return null;
        }
        Integer bufIdx = cs != null ? cs.wrapperBufParamIndex : null;
        Integer lenIdx = cs != null ? cs.wrapperLenParamIndex : null;
        if (bufIdx == null || lenIdx == null) {
            UiAnalysisFacade.WrapperParams wp = UiAnalysisFacade.resolveWrapperParams(wrapperFn);
            if (wp != null) {
                bufIdx = bufIdx != null ? bufIdx : wp.bufParamIndex();
                lenIdx = lenIdx != null ? lenIdx : wp.lenParamIndex();
            }
        }
        if (bufIdx == null || lenIdx == null) {
            if (wrapperFn.getParameterCount() >= 2) {
                bufIdx = bufIdx != null ? bufIdx : 0;
                lenIdx = lenIdx != null ? lenIdx : 1;
            } else {
                return null;
            }
        }
        HighFunction wrapperHf = FunctionUtils.getHighFunction(wrapperFn);
        if (wrapperHf == null) {
            return null;
        }
        return new org.awdp.helper.solver.FullSolver.SolveRequest(
                wrapperHf,
                bufIdx != null ? bufIdx : -1,
                lenIdx != null ? lenIdx : -1,
                null,
                hit.nullWriteKind,
                hit.nullWriteSource,
                Map.of(),
                hit.nullWriteProof);
    }

    private CallsiteFact findCallsiteFact(Address callsite) {
        if (ctx == null || callsite == null) {
            return null;
        }
        for (CallsiteFact cs : ctx.getHeapCallsiteFacts()) {
            if (cs != null && callsite.equals(cs.callsite)) {
                return cs;
            }
        }
        return null;
    }

    private static int severityRank(Object value) {
        if (value instanceof Severity s) {
            return severityRank(s);
        }
        if (value instanceof String str) {
            try {
                return severityRank(Severity.valueOf(str));
            } catch (Exception ignored) {
                return 99;
            }
        }
        return 99;
    }

    private static int severityRank(Severity s) {
        if (s == null) {
            return 99;
        }
        // Lower is more severe (so ASC sorts HIGH first).
        return switch (s) {
            case HIGH -> 0;
            case MED -> 1;
            case INFO -> 2;
        };
    }

    private static final class FindingsTableModel extends AbstractTableModel {

        private static final String[] COLS = {"Severity", "Type", "Callsite", "Function", "Summary"};
        private final List<Finding> findings;

        FindingsTableModel(List<Finding> findings) {
            this.findings = findings != null ? findings : Collections.emptyList();
        }

        Finding getFindingAt(int modelRow) {
            if (modelRow < 0 || modelRow >= findings.size()) {
                return null;
            }
            return findings.get(modelRow);
        }

        @Override
        public int getRowCount() {
            return findings.size();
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
            return switch (columnIndex) {
                case 0 -> Severity.class;
                default -> String.class;
            };
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            Finding f = findings.get(rowIndex);
            if (f == null) {
                return "";
            }
            return switch (columnIndex) {
                case 0 -> f.severity;
                case 1 -> f.type != null ? f.type.name() : "";
                case 2 -> formatCallsite(f);
                case 3 -> (f.fn != null ? f.fn.getName() : "unknown");
                case 4 -> (f.summary != null ? f.summary : "");
                default -> "";
            };
        }

        @Override
        public boolean isCellEditable(int rowIndex, int columnIndex) {
            return false;
        }
    }

    private static String formatCallsite(Finding f) {
        if (f == null) {
            return "unknown";
        }
        if (f.callsite != null) {
            return "0x" + Long.toHexString(f.callsite.getOffset());
        }
        return "unknown";
    }

    private static String formatEvidence(List<Long> addrs) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < addrs.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append("0x").append(Long.toHexString(addrs.get(i)));
        }
        return sb.toString();
    }

    private static final class SeverityRenderer extends DefaultTableCellRenderer {

        private static final Color FALLBACK_HIGH = new Color(210, 90, 90);
        private static final Color FALLBACK_MED = new Color(186, 120, 0);

        @Override
        public Component getTableCellRendererComponent(JTable table,
                                                       Object value,
                                                       boolean isSelected,
                                                       boolean hasFocus,
                                                       int row,
                                                       int column) {
            super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);

            Severity s = null;
            if (value instanceof Severity) {
                s = (Severity) value;
                setText(((Severity) value).name());
            } else if (value != null) {
                setText(String.valueOf(value));
            } else {
                setText("");
            }

            if (!isSelected) {
                Color fg;
                if (s == Severity.HIGH) {
                    fg = resolveSeverityColor(true);
                } else if (s == Severity.MED) {
                    fg = resolveSeverityColor(false);
                } else {
                    fg = UIManager.getColor("Label.disabledForeground");
                    if (fg == null) {
                        fg = Color.GRAY;
                    }
                }
                setForeground(fg);
            }

            setFont(getFont().deriveFont(Font.BOLD));
            return this;
        }

        private static Color resolveSeverityColor(boolean high) {
            // Prefer LAF-defined colors if present.
            Color c = UIManager.getColor(high ? "Label.errorForeground" : "Label.warningForeground");
            if (c != null) {
                return c;
            }
            // Fall back to the prior hardcoded palette used in this UI.
            return high ? FALLBACK_HIGH : FALLBACK_MED;
        }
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
}
