package org.awdp.helper;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.io.File;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingConstants;
import javax.swing.JButton;
import javax.swing.border.EmptyBorder;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.RenderingHints;
import java.awt.Graphics;
import java.awt.Graphics2D;
import javax.swing.JTextField;

/**
 * Modal dialog that renders the analysis report in a human friendly way.
 */
public class ReportDialog extends JDialog {

    private final File binary;

    public ReportDialog(JFrame owner, File binary, AnalysisRunner.Result result) {
        super(owner, "Analysis Report", true);
        this.binary = binary;
        setLayout(new BorderLayout(10, 10));
        setPreferredSize(new Dimension(760, 560));

        JPanel root = new JPanel(new BorderLayout(8, 12));
        root.setBorder(new EmptyBorder(10, 10, 10, 10));
        root.setBackground(new Color(245, 247, 252));

        ResultModel model = result.getModel();
        JTextField heading = buildSelectableField("ELF: " + binary.getAbsolutePath());
        heading.setFont(heading.getFont().deriveFont(Font.BOLD, 14f));
        heading.setBorder(new EmptyBorder(4, 4, 4, 4));
        heading.setOpaque(false);
        root.add(heading, BorderLayout.NORTH);

        JPanel summaryPanel = buildSummary(model);
        root.add(summaryPanel, BorderLayout.CENTER);

        JPanel rawPanel = buildRawJson(result.getJson());
        root.add(rawPanel, BorderLayout.SOUTH);

        add(root, BorderLayout.CENTER);
        pack();
        setLocationRelativeTo(owner);
    }

    private JPanel buildSummary(ResultModel model) {
        JPanel panel = new JPanel(new BorderLayout(6, 6));
        panel.setOpaque(false);

        List<ResultModel.Finding> findings = model.getFindings();
        Map<String, Long> riskCounts = findings.stream()
                .collect(Collectors.groupingBy(f -> f.risk, Collectors.counting()));
        int total = findings.size();
        long high = riskCounts.getOrDefault("HIGH", 0L);
        long medium = riskCounts.getOrDefault("MEDIUM", 0L);
        long low = riskCounts.getOrDefault("LOW", 0L);
        long patchable = findings.stream().filter(f -> f.patchPlan != null).count();
        long readChecks = model.getReadChecks() != null ? model.getReadChecks().size() : 0;
        long readOverflows = model.getReadChecks() != null
                ? model.getReadChecks().stream().filter(c -> c != null && "OVERFLOW".equals(c.decision)).count()
                : 0;

        JPanel header = new JPanel(new BorderLayout(6, 6));
        header.setOpaque(false);
        JPanel headerText = new JPanel();
        headerText.setOpaque(false);
        headerText.setLayout(new BoxLayout(headerText, BoxLayout.Y_AXIS));

        JTextField summary = buildSelectableField(
                "Findings: " + total +
                        "  |  Patchable vulns: " + patchable +
                        "  |  High: " + high + "  |  Medium: " + medium + "  |  Low: " + low);
        summary.setFont(summary.getFont().deriveFont(Font.BOLD, 13f));
        summary.setBorder(BorderFactory.createEmptyBorder(4, 6, 2, 6));
        summary.setOpaque(false);
        headerText.add(summary);

        if (patchable > 0) {
            Map<String, Long> modes = PatchPresentation.modeBreakdown(model);
            String modeLine = modes.entrySet().stream()
                    .map(e -> e.getKey() + "=" + e.getValue())
                    .collect(Collectors.joining("  "));
            JTextField modeSummary = buildSelectableField("Patch modes: " + modeLine);
            modeSummary.setBorder(BorderFactory.createEmptyBorder(0, 6, 4, 6));
            modeSummary.setOpaque(false);
            headerText.add(modeSummary);
        }

        Map<String, Long> matchModes = PatchPresentation.formatStringMatchModeBreakdown(model);
        if (!matchModes.isEmpty()) {
            String modeLine = matchModes.entrySet().stream()
                    .map(e -> e.getKey() + "=" + e.getValue())
                    .collect(Collectors.joining("  "));
            JTextField matchSummary = buildSelectableField("Format-string match modes: " + modeLine);
            matchSummary.setBorder(BorderFactory.createEmptyBorder(0, 6, 4, 6));
            matchSummary.setOpaque(false);
            headerText.add(matchSummary);
        }

        if (readChecks > 0) {
            JTextField readSummary = buildSelectableField("Read checks: " + readChecks + "  |  Overflows: " + readOverflows);
            readSummary.setBorder(BorderFactory.createEmptyBorder(0, 6, 4, 6));
            readSummary.setOpaque(false);
            headerText.add(readSummary);
        }

        header.add(headerText, BorderLayout.WEST);
        JButton copyFindings = new JButton("Copy findings");
        copyFindings.addActionListener(e -> copyToClipboard(formatFindings(findings)));
        header.add(copyFindings, BorderLayout.EAST);
        panel.add(header, BorderLayout.NORTH);

        JPanel listPanel = new JPanel();
        listPanel.setOpaque(false);
        listPanel.setLayout(new BoxLayout(listPanel, BoxLayout.Y_AXIS));
        if (findings.isEmpty()) {
            JTextField none = buildSelectableField("No dangling pointer / UAF findings were detected.");
            none.setBorder(new EmptyBorder(8, 8, 8, 8));
            none.setOpaque(false);
            listPanel.add(none);
        } else {
            for (ResultModel.Finding f : findings) {
                listPanel.add(buildFindingCard(f));
            }
        }

        JScrollPane scroll = new JScrollPane(listPanel);
        scroll.getViewport().setOpaque(false);
        scroll.setOpaque(false);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        scroll.setPreferredSize(new Dimension(720, 320));
        panel.add(scroll, BorderLayout.CENTER);
        return panel;
    }

    private JPanel buildFindingCard(ResultModel.Finding f) {
        CardPanel card = new CardPanel(14, new Color(255, 255, 255), new Color(210, 218, 230));
        card.setLayout(new BorderLayout(6, 6));
        card.setBorder(new EmptyBorder(10, 10, 10, 10));

        JTextField header = buildSelectableField(f.type + "  |  Risk: " + f.risk + "  |  Section: " + f.section);
        header.setFont(header.getFont().deriveFont(Font.BOLD, 12f));
        header.setOpaque(false);
        card.add(header, BorderLayout.NORTH);

        JTextArea details = new JTextArea();
        details.setEditable(false);
        details.setOpaque(false);
        details.setLineWrap(true);
        details.setWrapStyleWord(true);
        details.setFont(details.getFont().deriveFont(Font.PLAIN, 12f));
        if ("FORMAT_STRING".equals(f.type)) {
            details.setText("Function: " + f.function + "\n"
                    + "Call address: " + (f.callAddress != null ? f.callAddress : f.freeAddress) + "\n"
                    + "Target: " + (f.targetSymbol != null ? f.targetSymbol : "unknown") + "\n"
                    + "Format expr: " + (f.formatExpr != null ? f.formatExpr : "unknown") + "\n"
                    + "Resolved storage: " + formatStorage(f.storageLocation) + "\n"
                    + "Definite: " + (f.definite != null ? f.definite : "unknown") + "\n"
                    + "Format addr: " + (f.formatAddr != null ? f.formatAddr : "unknown") + "\n"
                    + "Memory: " + (f.memBlockName != null ? f.memBlockName : "unknown") +
                    (f.memPerms != null ? (" perms=" + f.memPerms) : "") + "\n"
                    + (f.reason != null ? ("Reason: " + f.reason) : ""));
        } else if ("BUFFER_OVERFLOW".equals(f.type) || "STACK_OVERFLOW".equals(f.type)) {
            details.setText("Function: " + f.function + "\n"
                    + "Call address: " + (f.callAddress != null ? f.callAddress : f.freeAddress) + "\n"
                    + "Target: " + (f.targetSymbol != null ? f.targetSymbol : "unknown") + "\n"
                    + "Match mode: " + (f.matchMode != null ? f.matchMode : "unknown") + "\n"
                    + "Buffer: " + formatStorage(f.storageLocation) +
                    (f.bufSize != null ? (" (size=" + f.bufSize + ")") : "") +
                    (f.bufSizeProof != null ? ("\nBuf size proof: " + f.bufSizeProof) : "") +
                    (f.writeSize != null ? ("\nWrite size: 0x" + Long.toHexString(f.writeSize)) : "") +
                    (f.overflowReason != null ? ("\nReason: " + f.overflowReason) : ""));
        } else {
            details.setText("Function: " + f.function + "\n"
                    + "Free address: " + f.freeAddress + "\n"
                    + "Storage location: " + formatStorage(f.storageLocation) + "\n"
                    + "Escaped: " + f.escaped + "  |  Nullified: " + f.nullified + "  |  Dangling slot: " + f.danglingSlot);
        }
        card.add(details, BorderLayout.CENTER);

        if (f.patchPlan != null) {
            JPanel footer = new JPanel(new BorderLayout());
            footer.setOpaque(false);

            JTextArea patchInfo = new JTextArea();
            patchInfo.setEditable(false);
            patchInfo.setOpaque(false);
            patchInfo.setLineWrap(true);
            patchInfo.setWrapStyleWord(true);
            patchInfo.setFont(patchInfo.getFont().deriveFont(Font.PLAIN, 12f));
            String mode = (f.patchPlan.kind != null && f.patchPlan.kind != PatchPlan.Kind.FREE_SLOT_CLEAR)
                    ? (f.patchPlan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING ? "PRINTF_FORCE_S" : f.patchPlan.kind.name())
                    : (f.patchPlan.mode != null ? f.patchPlan.mode.name() : "UNKNOWN");
            String action = f.patchPlan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING
                    ? "printf(\"%s\", " + (f.formatExpr != null ? f.formatExpr : "buf") + ")"
                    : PatchPresentation.patchAction(f.storageLocation, f.patchPlan);
            String source = f.patchPlan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING
                    ? "Format source: " + (f.formatExpr != null ? f.formatExpr : "unknown")
                    : PatchPresentation.patchDataSource(f.storageLocation, f.patchPlan);
            StringBuilder patchText = new StringBuilder();
            patchText.append("Patch action: ").append(action).append("\n");
            patchText.append("Patch mode: ").append(mode).append("\n");
            if (f.patchConfidence != null) {
                patchText.append("Patch confidence: ").append(f.patchConfidence).append("\n");
            }
            if (f.patchWarning != null) {
                patchText.append("Warning: ").append(f.patchWarning).append("\n");
            }
            patchText.append(source);
            patchInfo.setText(patchText.toString());
            footer.add(patchInfo, BorderLayout.CENTER);

            JButton tryPatch = new JButton("try".equalsIgnoreCase(f.patchConfidence) ? "try_patch (TRY)" : "try_patch");
            String tip = PatchPresentation.tooltip(f.patchPlan);
            if (tip != null) {
                tryPatch.setToolTipText("<html>" + tip.replace("\n", "<br/>") + "</html>");
            }
            tryPatch.addActionListener(e -> runPatchAsync(f.patchPlan, tryPatch));
            footer.add(tryPatch, BorderLayout.EAST);
            card.add(footer, BorderLayout.SOUTH);
        } else {
            String reason = PatchPresentation.humanRejectReason(f.patchRejectReason);
            JTextField reject = buildSelectableField("Unpatchable reason: " + reason);
            reject.setBorder(new EmptyBorder(6, 0, 0, 0));
            reject.setOpaque(false);
            card.add(reject, BorderLayout.SOUTH);
        }

        return card;
    }

    private void runPatchAsync(PatchPlan plan, JButton button) {
        if (plan == null || binary == null) {
            return;
        }
        button.setEnabled(false);
        javax.swing.SwingWorker<File, Void> worker = new javax.swing.SwingWorker<>() {
            @Override
            protected File doInBackground() throws Exception {
                return PatchApplier.apply(binary, plan);
            }

            @Override
            protected void done() {
                button.setEnabled(true);
                try {
                    File out = get();
                    javax.swing.JOptionPane.showMessageDialog(ReportDialog.this,
                            "Patched ELF written to:\n" + out.getAbsolutePath(),
                            "Patch complete",
                            javax.swing.JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    javax.swing.JOptionPane.showMessageDialog(ReportDialog.this,
                            "Patch failed: " + ex.getMessage(),
                            "Patch failed",
                            javax.swing.JOptionPane.ERROR_MESSAGE);
                }
            }
        };
        worker.execute();
    }

    private JPanel buildRawJson(String json) {
        JPanel panel = new JPanel(new BorderLayout(4, 4));
        panel.setOpaque(false);
        JPanel header = new JPanel(new BorderLayout(6, 6));
        header.setOpaque(false);
        JLabel label = new JLabel("Raw JSON output");
        label.setFont(label.getFont().deriveFont(Font.BOLD));
        header.add(label, BorderLayout.WEST);
        JButton copy = new JButton("Copy JSON");
        copy.addActionListener(e -> copyToClipboard(json));
        header.add(copy, BorderLayout.EAST);
        panel.add(header, BorderLayout.NORTH);

        JTextArea area = new JTextArea(json);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        area.setEditable(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setRows(5);

        JScrollPane scroll = new JScrollPane(area);
        panel.add(scroll, BorderLayout.CENTER);
        return panel;
    }

    private String formatStorage(StorageLocation loc) {
        if (loc == null) {
            return "unknown";
        }
        return loc.toString();
    }

    private void copyToClipboard(String text) {
        StringSelection sel = new StringSelection(text);
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(sel, null);
    }

    private String formatFindings(List<ResultModel.Finding> findings) {
        StringBuilder sb = new StringBuilder();
        for (ResultModel.Finding f : findings) {
            sb.append(f.type)
                    .append(" | Risk: ").append(f.risk)
                    .append(" | Section: ").append(f.section)
                    .append(" | Function: ").append(f.function)
                    .append(" | Free: ").append(f.freeAddress)
                    .append(" | Storage: ").append(formatStorage(f.storageLocation))
                    .append(" | Escaped: ").append(f.escaped)
                    .append(" | Nullified: ").append(f.nullified)
                    .append(" | Dangling slot: ").append(f.danglingSlot)
                    .append("\n");
        }
        return sb.toString();
    }

    private JTextField buildSelectableField(String text) {
        JTextField field = new JTextField(text);
        field.setEditable(false);
        field.setBorder(BorderFactory.createEmptyBorder());
        field.setBackground(new Color(0,0,0,0));
        field.setOpaque(false);
        field.setHorizontalAlignment(SwingConstants.LEFT);
        return field;
    }

    private static class CardPanel extends JPanel {
        private final int arc;
        private final Color fill;
        private final Color stroke;

        CardPanel(int arc, Color fill, Color stroke) {
            this.arc = arc;
            this.fill = fill;
            this.stroke = stroke;
            setOpaque(false);
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int w = getWidth();
            int h = getHeight();
            g2.setColor(fill);
            g2.fillRoundRect(0, 0, w - 1, h - 1, arc, arc);
            g2.setColor(stroke);
            g2.drawRoundRect(0, 0, w - 1, h - 1, arc, arc);
            g2.dispose();
        }
    }
}
