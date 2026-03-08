package org.awdp.helper.ui;
import org.awdp.helper.evidence.*;
import org.awdp.helper.model.Finding;
import org.awdp.helper.model.ResultModel;

import org.awdp.helper.*;

import org.awdp.helper.report.PatchPresentation;
import org.awdp.helper.patch.startup.SeccompFilterSpec;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FlowLayout;
import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingConstants;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JTabbedPane;
import javax.swing.JOptionPane;
import javax.swing.border.EmptyBorder;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.RenderingHints;
import java.awt.Graphics;
import java.awt.Graphics2D;
import javax.swing.JTextField;

/**
 * Modal dialog that renders the analysis report in a human friendly way.
 */
public class ReportDialog extends JDialog {

    static {
        try {
            var cs = ReportDialog.class.getProtectionDomain() != null
                    ? ReportDialog.class.getProtectionDomain().getCodeSource()
                    : null;
            System.err.println("[ui-guard] ReportDialog loaded from: " + (cs != null ? cs.getLocation() : "<unknown>"));

            String cp = System.getProperty("java.class.path", "");
            if (cp.isBlank()) {
                System.err.println("[ui-guard] classpath: <empty>");
            } else {
                String[] parts = cp.split(java.util.regex.Pattern.quote(java.io.File.pathSeparator));
                int n = Math.min(3, parts.length);
                System.err.println("[ui-guard] classpath(first " + n + "): ");
                for (int i = 0; i < n; i++) {
                    System.err.println("[ui-guard]   [" + i + "] " + parts[i]);
                }
                if (parts.length > n) {
                    System.err.println("[ui-guard] classpath(total): " + parts.length);
                }
            }
        } catch (Throwable t) {
            System.err.println("[ui-guard] failed: " + t);
        }
    }

    private final File binary;
    private final boolean enableExplainUI;
    private final Map<ResultModel.Finding, JCheckBox> patchSelections = new java.util.LinkedHashMap<>();
    private JButton patchSelectedButton;

    public ReportDialog(JFrame owner, File binary, AnalysisRunner.Result result) {
        this(owner, binary, result, false);
    }

    public ReportDialog(JFrame owner, File binary, AnalysisRunner.Result result, boolean enableExplainUI) {
        super(owner, "Analysis Report" + (Boolean.getBoolean("awdp.dev") ? " (DEV)" : ""), true);
        this.binary = binary;
        this.enableExplainUI = enableExplainUI;
        setLayout(new BorderLayout(10, 10));
        setPreferredSize(new Dimension(760, 560));

        JPanel root = new JPanel(new BorderLayout(8, 12));
        root.setBorder(new EmptyBorder(10, 10, 10, 10));
        root.setBackground(new Color(245, 247, 252));

        JTextField heading = buildSelectableField("ELF: " + binary.getAbsolutePath());
        heading.setFont(heading.getFont().deriveFont(Font.BOLD, 14f));
        heading.setBorder(new EmptyBorder(4, 4, 4, 4));
        heading.setOpaque(false);
        root.add(heading, BorderLayout.NORTH);

        JPanel summaryPanel = buildSummary(result);
        root.add(summaryPanel, BorderLayout.CENTER);

        JPanel rawPanel = buildRawJson(result);
        root.add(rawPanel, BorderLayout.SOUTH);

        add(root, BorderLayout.CENTER);
        pack();
        setLocationRelativeTo(owner);
    }

    private JPanel buildSummary(AnalysisRunner.Result result) {
        ResultModel model = result != null ? result.getModel() : null;
        JPanel panel = new JPanel(new BorderLayout(6, 6));
        panel.setOpaque(false);

        List<ResultModel.Finding> findings = model != null ? filterVisibleFindings(model.getFindings()) : List.of();

        List<ResultModel.Finding> patchableFindings = new ArrayList<>();
        List<ResultModel.Finding> unpatchableFindings = new ArrayList<>();
        for (ResultModel.Finding f : findings) {
            if (f != null && f.patchPlan != null) {
                patchableFindings.add(f);
            } else {
                unpatchableFindings.add(f);
            }
        }
        long unpatchable = unpatchableFindings.size();
        long safeAutoPatches = patchableFindings.stream().filter(this::isSafeAutoPatch).count();
        long reviewRequired = patchableFindings.stream().filter(f -> !isSafeAutoPatch(f)).count();

        JPanel header = new JPanel(new BorderLayout(6, 6));
        header.setOpaque(false);
        header.add(buildPatchPlanSummaryPanel(model, findings, safeAutoPatches, reviewRequired, unpatchable), BorderLayout.CENTER);
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        actions.setOpaque(false);
        JButton installSeccomp = new JButton("Install seccomp-bpf");
        installSeccomp.addActionListener(e -> openStartupSeccompDialog(result, installSeccomp));
        actions.add(installSeccomp);
        JButton copyFindings = new JButton("Copy findings");
        copyFindings.addActionListener(e -> copyToClipboard(formatReport(model)));
        actions.add(copyFindings);
        header.add(actions, BorderLayout.EAST);
        panel.add(header, BorderLayout.NORTH);

        List<ResultModel.RiskWarning> warnings = model != null ? model.getRiskWarnings() : null;
        JTabbedPane tabs = buildFindingsTabs(findings, patchableFindings, unpatchableFindings, warnings);

        // Analysis-only heap risks (findings) tab: show only when present.
        AnalysisContext ctx = result != null ? result.getContext() : null;

        // Analysis-only heap facts tab: show only when present.
        if (ctx != null) {
            List<HeapFactsPanel.HeapFact> heapFacts = HeapFactsPanel.buildFacts(ctx);
            if (heapFacts != null && !heapFacts.isEmpty()) {
                tabs.addTab("heap_facts (" + heapFacts.size() + ")", new HeapFactsPanel(heapFacts));
            }
        }

        List<Finding> heapRisks = filterVisibleHeapFindings(ctx != null ? ctx.getHeapFindings() : null);
        if (!heapRisks.isEmpty()) {
            tabs.addTab("heap_findings (" + heapRisks.size() + ")", new HeapRisksPanel(heapRisks, ctx));
        }
        panel.add(tabs, BorderLayout.CENTER);
        return panel;
    }

    private JTabbedPane buildFindingsTabs(List<ResultModel.Finding> all,
                                         List<ResultModel.Finding> patchable,
                                         List<ResultModel.Finding> unpatchable,
                                         List<ResultModel.RiskWarning> warnings) {
        List<ResultModel.RiskWarning> visibleWarnings = filterVisibleWarnings(all, warnings);
        int warningsCount = visibleWarnings.size();
        long highRiskFindings = all != null ? all.stream().filter(this::isHighRisk).count() : 0;
        int allCount = (all != null ? all.size() : 0) + warningsCount;
        int patchableCount = patchable != null ? patchable.size() : 0;
        int unpatchableCount = unpatchable != null ? unpatchable.size() : 0;
        int highRiskCount = (int) highRiskFindings + warningsCount;

        JTabbedPane tabs = new JTabbedPane();
        tabs.setOpaque(false);

        tabs.addTab("All Findings (" + allCount + ")", buildTabAll(all, visibleWarnings));
        tabs.addTab("Patchable (" + patchableCount + ")", buildTabPatchable(patchable));
        tabs.addTab("High Risk (" + highRiskCount + ")", buildTabHighRisk(all, visibleWarnings));
        tabs.addTab("Unpatchable (" + unpatchableCount + ")", buildTabUnpatchable(unpatchable));
        return tabs;
    }

    private List<ResultModel.RiskWarning> filterVisibleWarnings(List<ResultModel.Finding> all,
                                                               List<ResultModel.RiskWarning> warnings) {
        if (warnings == null || warnings.isEmpty()) {
            return List.of();
        }
        List<ResultModel.RiskWarning> out = new ArrayList<>();
        for (ResultModel.RiskWarning w : warnings) {
            if (w == null) {
                continue;
            }
            // Potential memcpy risk already has a dedicated memcpy finding card;
            // avoid rendering a second warning card for the same callsite.
            if (isMemcpyPotentialWarning(w) && hasMemcpyFindingAtCall(all, w.callAddress)) {
                continue;
            }
            out.add(w);
        }
        return out;
    }

    private List<ResultModel.Finding> filterVisibleFindings(List<ResultModel.Finding> findings) {
        if (findings == null || findings.isEmpty()) {
            return List.of();
        }
        List<ResultModel.Finding> out = new ArrayList<>();
        for (ResultModel.Finding f : findings) {
            if (f == null) {
                continue;
            }
            if (isBenignNullifiedDanglingFinding(f)) {
                continue;
            }
            out.add(f);
        }
        return out;
    }

    private boolean isBenignNullifiedDanglingFinding(ResultModel.Finding f) {
        if (f == null || !"DANGLING_POINTER".equals(f.type)) {
            return false;
        }
        DanglingPointerDetails dp = danglingDetailsOrNull(f);
        String reason = dp != null ? dp.eligibilityReason : null;
        if (reason != null && "already nullified".equalsIgnoreCase(reason.trim())) {
            return true;
        }
        if (dp != null && !dp.canPatch && !f.danglingSlot) {
            String level = dp.eligibilityLevel != null ? dp.eligibilityLevel.trim() : "";
            String storageRegion = dp.storageRegion != null ? dp.storageRegion.trim() : "";
            String loweredReason = reason != null ? reason.toLowerCase(Locale.ROOT) : "";
            if ("DROP".equalsIgnoreCase(level)) {
                return true;
            }
            if ("HEAP_OBJECT".equalsIgnoreCase(storageRegion) || "HEAP_ARRAY".equalsIgnoreCase(storageRegion)) {
                return true;
            }
            if (loweredReason.contains("not replayable") || loweredReason.contains("already nullified")) {
                return true;
            }
        }
        return f.nullified && !escapedForPresentation(f) && !f.danglingSlot;
    }

    private boolean isMemcpyPotentialWarning(ResultModel.RiskWarning w) {
        return w != null && "MEMCPY_LEN_USER_CONTROLLED".equals(w.id);
    }

    private boolean hasMemcpyFindingAtCall(List<ResultModel.Finding> all, String callAddress) {
        if (all == null || all.isEmpty() || callAddress == null) {
            return false;
        }
        for (ResultModel.Finding f : all) {
            if (f == null) {
                continue;
            }
            if (!"STACK_OVERFLOW".equals(f.type)) {
                continue;
            }
            if (f.callAddress == null || !callAddress.equals(f.callAddress)) {
                continue;
            }
            if (f.matchMode != null && f.matchMode.startsWith("MEMCPY_")) {
                return true;
            }
        }
        return false;
    }

    private List<Finding> filterVisibleHeapFindings(List<Finding> findings) {
        if (findings == null || findings.isEmpty()) {
            return List.of();
        }
        List<Finding> out = new ArrayList<>();
        for (Finding finding : findings) {
            if (finding == null || finding.severity == null) {
                continue;
            }
            if (finding.severity == org.awdp.helper.types.Severity.INFO) {
                continue;
            }
            out.add(finding);
        }
        return out;
    }

    private JPanel buildTabAll(List<ResultModel.Finding> all, List<ResultModel.RiskWarning> warnings) {
        JPanel list = new JPanel();
        list.setOpaque(false);
        list.setLayout(new BoxLayout(list, BoxLayout.Y_AXIS));

        if (warnings != null && !warnings.isEmpty()) {
            list.add(buildMutedLine("Security risk warnings are listed first."));
            for (ResultModel.RiskWarning w : warnings) {
                list.add(buildRiskWarningCard(w));
            }
        }

        if (all == null || all.isEmpty()) {
            list.add(buildMutedLine("No findings."));
        } else {
            for (ResultModel.Finding f : all) {
                if (f == null) {
                    continue;
                }
                if (f.patchPlan != null) {
                    list.add(buildPatchDecisionCard(f, false));
                } else {
                    list.add(buildUnpatchableDecisionCard(f, isHighRisk(f)));
                }
            }
        }
        return wrapInScroll(list);
    }

    private JPanel buildTabPatchable(List<ResultModel.Finding> patchable) {
        // Reset selections to avoid stale components across rebuilds.
        patchSelections.clear();

        JPanel list = new JPanel();
        list.setOpaque(false);
        list.setLayout(new BoxLayout(list, BoxLayout.Y_AXIS));

        if (patchable == null || patchable.isEmpty()) {
            list.add(buildMutedLine("No patchable findings."));
        } else {
            list.add(buildMutedLine("Tip: open “Show details” to review addresses/storage/patch summary before applying."));
            for (ResultModel.Finding f : patchable) {
                list.add(buildPatchDecisionCard(f, true));
            }
        }

        JPanel tab = new JPanel(new BorderLayout());
        tab.setOpaque(false);
        tab.add(wrapInScroll(list), BorderLayout.CENTER);

        patchSelectedButton = new JButton("Patch Selected");
        patchSelectedButton.setEnabled(false);
        patchSelectedButton.addActionListener(e -> runBatchPatchAsync(collectSelectedFindings()));
        JPanel batchPanel = new JPanel(new BorderLayout());
        batchPanel.setOpaque(false);
        batchPanel.setBorder(new EmptyBorder(8, 0, 0, 0));
        batchPanel.add(patchSelectedButton, BorderLayout.EAST);
        tab.add(batchPanel, BorderLayout.SOUTH);
        return tab;
    }

    private JPanel buildTabHighRisk(List<ResultModel.Finding> all, List<ResultModel.RiskWarning> warnings) {
        JPanel list = new JPanel();
        list.setOpaque(false);
        list.setLayout(new BoxLayout(list, BoxLayout.Y_AXIS));

        if (warnings != null && !warnings.isEmpty()) {
            for (ResultModel.RiskWarning w : warnings) {
                list.add(buildRiskWarningCard(w));
            }
        }

        boolean any = false;
        if (all != null) {
            for (ResultModel.Finding f : all) {
                if (f == null || !isHighRisk(f)) {
                    continue;
                }
                any = true;
                if (f.patchPlan != null) {
                    list.add(buildPatchDecisionCard(f, false));
                } else {
                    list.add(buildUnpatchableDecisionCard(f, true));
                }
            }
        }
        if ((warnings == null || warnings.isEmpty()) && !any) {
            list.add(buildMutedLine("No HIGH risk items."));
        }
        return wrapInScroll(list);
    }

    private JPanel buildTabUnpatchable(List<ResultModel.Finding> unpatchable) {
        JPanel list = new JPanel();
        list.setOpaque(false);
        list.setLayout(new BoxLayout(list, BoxLayout.Y_AXIS));

        if (unpatchable == null || unpatchable.isEmpty()) {
            list.add(buildMutedLine("No unpatchable findings."));
        } else {
            for (ResultModel.Finding f : unpatchable) {
                if (f == null) {
                    continue;
                }
                list.add(buildUnpatchableDecisionCard(f, isHighRisk(f)));
            }
        }
        return wrapInScroll(list);
    }

    private JPanel wrapInScroll(JPanel content) {
        JScrollPane scroll = new JScrollPane(content);
        scroll.getViewport().setOpaque(false);
        scroll.setOpaque(false);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        scroll.setPreferredSize(new Dimension(720, 320));
        JPanel p = new JPanel(new BorderLayout());
        p.setOpaque(false);
        p.add(scroll, BorderLayout.CENTER);
        return p;
    }

    private JPanel buildPatchDecisionCard(ResultModel.Finding f, boolean allowSelect) {
        CardPanel card = new CardPanel(14, new Color(255, 255, 255), new Color(210, 218, 230));
        card.setLayout(new BorderLayout(6, 8));
        card.setBorder(new EmptyBorder(10, 10, 10, 10));

        String risk = (f != null && f.risk != null) ? f.risk : "UNKNOWN";
        String type = f != null ? f.type : "UNKNOWN";
        String headerTail = "  |  Patchable: YES";
        DanglingPointerDetails dp = danglingDetailsOrNull(f);
        if (dp != null) {
            headerTail = "  |  " + danglingPatchStatusLabel(dp, f.patchPlan != null);
        }
        String tipHtml = dp != null ? danglingPatchTooltipHtml(dp, f.patchPlan != null) : null;
        JComponent header = buildRiskHeader(type, risk, headerTail, tipHtml);
        card.add(header, BorderLayout.NORTH);

        String mode = "UNKNOWN";
        String confidence = f != null && f.patchConfidence != null ? f.patchConfidence : "unknown";
        if (f != null && f.patchPlan != null) {
            mode = (f.patchPlan.kind != null && f.patchPlan.kind != PatchPlan.Kind.FREE_SLOT_CLEAR)
                    ? (f.patchPlan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING ? "PRINTF_FORCE_S" : f.patchPlan.kind.name())
                    : (f.patchPlan.mode != null ? f.patchPlan.mode.name() : "UNKNOWN");
        }

        String effect = (f != null && f.patchPlan != null)
                ? (f.patchPlan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING
                        ? ("printf(\"%s\", " + (f.formatExpr != null ? f.formatExpr : "buf") + ")")
                        : PatchPresentation.patchAction(f.storageLocation, f.patchPlan))
                : "unknown";
        String source = (f != null && f.patchPlan != null)
                ? (f.patchPlan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING
                        ? ("Format source: " + (f.formatExpr != null ? f.formatExpr : "unknown"))
                        : PatchPresentation.patchDataSource(f.storageLocation, f.patchPlan))
                : "";

        // High-level summary (always visible).
        JTextArea summary = new JTextArea();
        summary.setEditable(false);
        summary.setOpaque(false);
        summary.setLineWrap(true);
        summary.setWrapStyleWord(true);
        summary.setFont(summary.getFont().deriveFont(Font.PLAIN, 12f));
        String fn = f.function != null ? f.function : "unknown";
        StringBuilder sbSummary = new StringBuilder();
        sbSummary.append("Function: ").append(fn).append("\n");
        sbSummary.append("Patch confidence: ").append(confidence).append("\n");
        sbSummary.append("Patch effect: ").append(effect);
        if (!isSafeAutoPatch(f)) {
            sbSummary.append("\n");
            sbSummary.append("Review-required: ")
                    .append(f.patchWarning != null && !f.patchWarning.isBlank() ? f.patchWarning : "confidence != safe");
        }
        summary.setText(sbSummary.toString());
        JPanel center = new JPanel();
        center.setOpaque(false);
        center.setLayout(new BoxLayout(center, BoxLayout.Y_AXIS));
        center.add(summary);
        if (isNotConfirmedMemcpyFinding(f)) {
            JLabel notConfirmed = new JLabel("Not Confirmed");
            notConfirmed.setForeground(new Color(196, 152, 0));
            notConfirmed.setFont(notConfirmed.getFont().deriveFont(Font.BOLD, 12f));
            notConfirmed.setBorder(new EmptyBorder(6, 0, 0, 0));
            center.add(notConfirmed);
        }
        card.add(center, BorderLayout.CENTER);

        JPanel footer = new JPanel(new BorderLayout(6, 6));
        footer.setOpaque(false);

        JCheckBox select = null;
        if (allowSelect) {
            select = new JCheckBox();
            select.setOpaque(false);
            patchSelections.put(f, select);
            select.addActionListener(e -> updatePatchSelectedState());
            footer.add(select, BorderLayout.WEST);
        }

        JPanel actions = new JPanel();
        actions.setOpaque(false);
        actions.setLayout(new BoxLayout(actions, BoxLayout.X_AXIS));

        JButton showDetails = new JButton("Show details");
        JButton whySafe = new JButton("Why this is safe?");
        JButton tryPatch = new JButton("Try Patch");

        // Preserve existing tooltip content (derived from PatchPlan fields).
        String tip = f != null && f.patchPlan != null ? PatchPresentation.tooltip(f.patchPlan) : null;
        if (tip != null) {
            String patchTipHtml = "<html>" + tip.replace("\n", "<br/>") + "</html>";
            tryPatch.setToolTipText(patchTipHtml);
            if (select != null) {
                select.setToolTipText(patchTipHtml);
            }
        }

        // Details panel (collapsed by default): addresses/section/storage/patch mode/source.
        JPanel detailsPanel = new JPanel(new BorderLayout());
        detailsPanel.setOpaque(false);
        JTextArea whyText = new JTextArea();
        whyText.setEditable(false);
        whyText.setOpaque(false);
        whyText.setLineWrap(true);
        whyText.setWrapStyleWord(true);
        whyText.setFont(whyText.getFont().deriveFont(Font.PLAIN, 12f));
        whyText.setText(buildWhySafeText(f));
        whyText.setVisible(false);
        JTextArea tech = new JTextArea();
        tech.setEditable(false);
        tech.setOpaque(false);
        tech.setLineWrap(true);
        tech.setWrapStyleWord(true);
        tech.setFont(tech.getFont().deriveFont(Font.PLAIN, 12f));
        tech.setText(buildPatchTechnicalDetails(f, mode, source));
        tech.setVisible(false);

        JPanel inner = new JPanel();
        inner.setOpaque(false);
        inner.setLayout(new BoxLayout(inner, BoxLayout.Y_AXIS));
        inner.add(tech);
        inner.add(whyText);
        detailsPanel.add(inner, BorderLayout.CENTER);

        showDetails.addActionListener(e -> {
            boolean now = !tech.isVisible();
            tech.setVisible(now);
            // Keep rationale hidden unless explicitly toggled.
            if (!now) {
                whyText.setVisible(false);
                whySafe.setText("Why this is safe?");
            }
            showDetails.setText(now ? "Hide details" : "Show details");
            card.revalidate();
            card.repaint();
        });

        whySafe.addActionListener(e -> {
            if (!tech.isVisible()) {
                // Auto-open details to avoid growing the card unexpectedly.
                tech.setVisible(true);
                showDetails.setText("Hide details");
            }
            boolean now = !whyText.isVisible();
            whyText.setVisible(now);
            whySafe.setText(now ? "Hide rationale" : "Why this is safe?");
            card.revalidate();
            card.repaint();
        });

        tryPatch.addActionListener(e -> runPatchAsync(f.patchPlan, tryPatch));
        actions.add(showDetails);
        actions.add(javax.swing.Box.createHorizontalStrut(8));
        actions.add(whySafe);
        actions.add(javax.swing.Box.createHorizontalStrut(8));
        actions.add(tryPatch);
        footer.add(actions, BorderLayout.EAST);

        JPanel south = new JPanel();
        south.setOpaque(false);
        south.setLayout(new BoxLayout(south, BoxLayout.Y_AXIS));
        south.add(footer);
        south.add(detailsPanel);

        if (enableExplainUI) {
            ExplainBundle bundle = ExplainBuilder.explainFinding(f);
            warnIfExplainMissingForFinding(f, bundle);
            ExplainPanel explain = new ExplainPanel(bundle);
            south.add(explain);
        }
        card.add(south, BorderLayout.SOUTH);

        return card;
    }

    private boolean isNotConfirmedMemcpyFinding(ResultModel.Finding f) {
        if (f == null) {
            return false;
        }
        if (!"STACK_OVERFLOW".equals(f.type)) {
            return false;
        }
        if (f.matchMode == null || !f.matchMode.startsWith("MEMCPY_")) {
            return false;
        }
        if (f.patchConfidence == null || !"try".equalsIgnoreCase(f.patchConfidence.trim())) {
            return false;
        }
        return f.patchWarning != null && !f.patchWarning.isBlank();
    }

    private String buildPatchTechnicalDetails(ResultModel.Finding f, String mode, String source) {
        if (f == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("Technical details:\n");
        sb.append("• Call address: ").append(f.callAddress != null ? f.callAddress : (f.freeAddress != null ? f.freeAddress : "unknown")).append("\n");
        if (f.section != null) sb.append("• Section: ").append(f.section).append("\n");
        if (f.targetSymbol != null) sb.append("• Target: ").append(f.targetSymbol).append("\n");
        if (f.storageLocation != null) sb.append("• Storage: ").append(formatStorage(f.storageLocation)).append("\n");
        sb.append("• Patch mode: ").append(mode).append("\n");
        if (source != null && !source.isBlank()) sb.append("• ").append(source).append("\n");
        String tip = f.patchPlan != null ? PatchPresentation.tooltip(f.patchPlan) : null;
        if (tip != null && !tip.isBlank()) sb.append("• Binary impact: ").append(tip.replace("\n", " | ")).append("\n");
        return sb.toString().trim();
    }

    private JPanel buildUnpatchableDecisionCard(ResultModel.Finding f, boolean danger) {
        Color fill = danger ? new Color(255, 245, 245) : new Color(255, 255, 255);
        Color stroke = danger ? new Color(230, 190, 190) : new Color(210, 218, 230);
        CardPanel card = new CardPanel(14, fill, stroke);
        card.setLayout(new BorderLayout(6, 8));
        card.setBorder(new EmptyBorder(10, 10, 10, 10));

        String risk = (f != null && f.risk != null) ? f.risk : "UNKNOWN";
        String type = f != null ? f.type : "UNKNOWN";
        DanglingPointerDetails dp = danglingDetailsOrNull(f);
        String headerTail = "  |  Patchable: NO";
        if (dp != null) {
            headerTail = "  |  " + danglingPatchStatusLabel(dp, f != null && f.patchPlan != null);
        }
        String tipHtml = dp != null ? danglingPatchTooltipHtml(dp, f != null && f.patchPlan != null) : null;
        JComponent header = buildRiskHeader(type, risk, headerTail, tipHtml);
        card.add(header, BorderLayout.NORTH);

        // High-level summary
        JTextArea summary = new JTextArea();
        summary.setEditable(false);
        summary.setOpaque(false);
        summary.setLineWrap(true);
        summary.setWrapStyleWord(true);
        summary.setFont(summary.getFont().deriveFont(Font.PLAIN, 12f));
        if (dp != null) {
            String eligibility = (dp.eligibilityLevel != null && !dp.eligibilityLevel.isBlank()) ? dp.eligibilityLevel : "DROP";
            String action = danglingPatchActionLabel(dp, f != null && f.patchPlan != null);
            String reason = (dp.eligibilityReason != null && !dp.eligibilityReason.isEmpty())
                ? dp.eligibilityReason
                : PatchPresentation.humanRejectReason(f != null ? f.patchRejectReason : null);
            StringBuilder sb = new StringBuilder();
            sb.append("Function: ").append(f != null && f.function != null ? f.function : "unknown").append("\n");
            sb.append("Patch Eligibility: ").append(eligibility).append("\n");
            sb.append("Patch Action: ").append(action);
            if (reason != null && !reason.isBlank()) {
            sb.append("\n");
            sb.append("Reason: ").append(reason);
            }
            summary.setText(sb.toString());
        } else {
            String reason = PatchPresentation.humanRejectReason(f != null ? f.patchRejectReason : null);
            summary.setText("Function: " + (f != null && f.function != null ? f.function : "unknown") + "\n"
                + "Reason: " + reason);
        }
        card.add(summary, BorderLayout.CENTER);

        JButton showDetails = new JButton("Show details");
        JTextArea details = new JTextArea();
        details.setEditable(false);
        details.setOpaque(false);
        details.setLineWrap(true);
        details.setWrapStyleWord(true);
        details.setFont(details.getFont().deriveFont(Font.PLAIN, 12f));
        details.setText(buildUnpatchableText(f));
        details.setVisible(false);
        showDetails.addActionListener(e -> {
            boolean now = !details.isVisible();
            details.setVisible(now);
            showDetails.setText(now ? "Hide details" : "Show details");
            card.revalidate();
            card.repaint();
        });

        JPanel south = new JPanel();
        south.setOpaque(false);
        south.setLayout(new BoxLayout(south, BoxLayout.Y_AXIS));
        JPanel footer = new JPanel(new BorderLayout());
        footer.setOpaque(false);
        footer.add(showDetails, BorderLayout.EAST);
        south.add(footer);
        south.add(details);

        if (enableExplainUI) {
            ExplainBundle bundle = ExplainBuilder.explainFinding(f);
            warnIfExplainMissingForFinding(f, bundle);
            ExplainPanel explain = new ExplainPanel(bundle);
            south.add(explain);
        }
        card.add(south, BorderLayout.SOUTH);
        return card;
    }

    private JPanel buildRiskWarningCard(ResultModel.RiskWarning w) {
        boolean isMemcpy = w != null && "STACK_OVERFLOW_MEMCPY".equals(w.id);
        boolean isMemcpyPotential = w != null && "MEMCPY_LEN_USER_CONTROLLED".equals(w.id);
        Color fill = isMemcpy ? new Color(255, 235, 235) : new Color(255, 245, 245);
        Color stroke = isMemcpy ? new Color(210, 90, 90) : new Color(230, 190, 190);
        CardPanel card = new CardPanel(14, fill, stroke);
        card.setLayout(new BorderLayout(6, 6));
        card.setBorder(new EmptyBorder(10, 10, 10, 10));

        String headerText;
        if (isMemcpy) {
            headerText = "STACK_OVERFLOW_MEMCPY" + "  |  DANGER" + "  |  Not auto-patchable";
        } else if (isMemcpyPotential) {
            headerText = "MEMCPY_LEN_USER_CONTROLLED" + "  |  POTENTIAL" + "  |  Patch available (review required)";
        } else {
            headerText = (w.id != null ? w.id : "RISK_WARNING") +
                    "  |  Risk: " + (w.severity != null ? w.severity : "UNKNOWN") +
                    "  |  Not auto-patchable";
        }
        JComponent header;
        if (isMemcpy) {
            header = buildRiskHeader("STACK_OVERFLOW_MEMCPY  |  DANGER", "HIGH", "  |  Not auto-patchable", null);
        } else if (isMemcpyPotential) {
            header = buildRiskHeader("MEMCPY_LEN_USER_CONTROLLED  |  POTENTIAL", "MEDIUM", "  |  Patch available (review required)", null);
        } else {
            String risk = w != null && w.severity != null ? w.severity : "UNKNOWN";
            String type = w != null && w.id != null ? w.id : "RISK_WARNING";
            header = buildRiskHeader(type, risk, "  |  Not auto-patchable", null);
        }
        card.add(header, BorderLayout.NORTH);

        String dstSize = mapValue(w.details, "dst_size");
        String maxLen = mapValue(w.details, "max_len");
        String confidence = mapValue(w.details, "confidence");
        String detailLine = "memcpy(dest[" + dstSize + "], len), maxLen=" + maxLen;

        JTextArea summary = new JTextArea();
        summary.setEditable(false);
        summary.setOpaque(false);
        summary.setLineWrap(true);
        summary.setWrapStyleWord(true);
        summary.setFont(summary.getFont().deriveFont(Font.PLAIN, 12f));
        if (isMemcpy) {
            summary.setText("User-controlled length copied into a stack buffer. Exploitation likely. Manual fix required.");
        } else if (isMemcpyPotential) {
            summary.setText("Potential overflow only: length is user-controlled and may exceed destination size. Patch can be applied in review-required mode.");
        } else {
            summary.setText("Non-auto-patchable risk warning.");
        }
        card.add(summary, BorderLayout.CENTER);

        JButton showDetails = new JButton("Show details");
        JTextArea details = new JTextArea();
        details.setEditable(false);
        details.setOpaque(false);
        details.setLineWrap(true);
        details.setWrapStyleWord(true);
        details.setFont(details.getFont().deriveFont(Font.PLAIN, 12f));
        if (isMemcpy) {
            details.setText("Technical details:\n"
                    + "• Function: " + (w.function != null ? w.function : "unknown") + "\n"
                    + "• Call address: " + (w.callAddress != null ? w.callAddress : "unknown") + "\n"
                    + "• Evidence: dest buffer size=" + dstSize + ", max observed/proved len=" + maxLen + "\n"
                    + "• Confidence: " + confidence);
        } else if (isMemcpyPotential) {
            details.setText("Technical details:\n"
                    + "• Function: " + (w.function != null ? w.function : "unknown") + "\n"
                    + "• Call address: " + (w.callAddress != null ? w.callAddress : "unknown") + "\n"
                    + "• Evidence: dest buffer size=" + dstSize + ", max observed/proved len=" + maxLen + "\n"
                    + "• Classification: potential overflow (not proven on all paths)\n"
                    + "• Patch mode: available as TRY / review-required");
        } else {
            details.setText("Technical details:\n"
                    + "• Function: " + (w.function != null ? w.function : "unknown") + "\n"
                    + "• Call address: " + (w.callAddress != null ? w.callAddress : "unknown") + "\n"
                    + "• " + detailLine + "\n"
                    + "• Confidence: " + confidence);
        }
        details.setVisible(false);
        showDetails.addActionListener(e -> {
            boolean now = !details.isVisible();
            details.setVisible(now);
            showDetails.setText(now ? "Hide details" : "Show details");
            card.revalidate();
            card.repaint();
        });

        JPanel south = new JPanel();
        south.setOpaque(false);
        south.setLayout(new BoxLayout(south, BoxLayout.Y_AXIS));
        JPanel footer = new JPanel(new BorderLayout());
        footer.setOpaque(false);
        footer.add(showDetails, BorderLayout.EAST);
        south.add(footer);
        south.add(details);
        card.add(south, BorderLayout.SOUTH);
        return card;
    }

    private JPanel buildPatchPlanSummaryPanel(ResultModel model,
                                             List<ResultModel.Finding> findings,
                                             long safeAutoPatches,
                                             long reviewRequired,
                                             long unpatchable) {
        CardPanel card = new CardPanel(14, new Color(248, 250, 255), new Color(210, 218, 230));
        card.setLayout(new BorderLayout(6, 6));
        card.setBorder(new EmptyBorder(10, 10, 10, 10));

        JTextField title = buildSelectableField("Patch Plan Summary");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 13f));
        title.setOpaque(false);
        card.add(title, BorderLayout.NORTH);

        JTextArea body = new JTextArea();
        body.setEditable(false);
        body.setOpaque(false);
        body.setLineWrap(true);
        body.setWrapStyleWord(true);
        body.setFont(body.getFont().deriveFont(Font.PLAIN, 12f));

        String impact = buildBinaryImpactSummary(findings);
        String next = buildRecommendedNextAction(safeAutoPatches, reviewRequired, unpatchable, model != null ? model.getRiskWarnings() : null);

        StringBuilder sb = new StringBuilder();
        sb.append("✔ ").append(safeAutoPatches).append(" safe auto-patch available\n");
        sb.append("⚠ ").append(reviewRequired).append(" patch requires manual review\n");
        sb.append("✘ ").append(unpatchable).append(" finding(s) currently unpatchable\n");
        sb.append("Binary impact: ").append(impact).append("\n");
        sb.append("Recommended next action: ").append(next);
        body.setText(sb.toString());
        card.add(body, BorderLayout.CENTER);

        // Keep existing mode breakdown available without re-scoring findings.
        Map<String, Long> modes = PatchPresentation.modeBreakdown(model);
        if (!modes.isEmpty()) {
            String modeLine = modes.entrySet().stream()
                    .map(e -> e.getKey() + "=" + e.getValue())
                    .collect(Collectors.joining("  "));
            JTextField modeSummary = buildSelectableField("Patch modes: " + modeLine);
            modeSummary.setBorder(BorderFactory.createEmptyBorder(6, 0, 0, 0));
            modeSummary.setOpaque(false);
            card.add(modeSummary, BorderLayout.SOUTH);
        }
        return card;
    }

    private JTextField buildMutedLine(String text) {
        JTextField t = buildSelectableField(text);
        t.setBorder(new EmptyBorder(0, 8, 8, 8));
        t.setOpaque(false);
        t.setForeground(new Color(90, 90, 90));
        return t;
    }

    private boolean isSafeAutoPatch(ResultModel.Finding f) {
        if (f == null || f.patchPlan == null) {
            return false;
        }
        String c = f.patchConfidence;
        return c != null && "safe".equalsIgnoreCase(c.trim());
    }

    private boolean isHighRisk(ResultModel.Finding f) {
        if (f == null || f.risk == null) {
            return false;
        }
        return "HIGH".equalsIgnoreCase(f.risk.trim());
    }

    private String buildBinaryImpactSummary(List<ResultModel.Finding> findings) {
        if (findings == null) {
            return "unknown";
        }
        PatchPlan anyPlan = null;
        for (ResultModel.Finding f : findings) {
            if (f != null && f.patchPlan != null) {
                anyPlan = f.patchPlan;
                break;
            }
        }
        if (anyPlan == null) {
            return "no patch plan available (analysis-only)";
        }
        String tip = PatchPresentation.tooltip(anyPlan);
        if (tip == null || tip.isBlank()) {
            return ".eh_frame injection patch (details unavailable)";
        }
        String first = tip.split("\\n")[0];
        String second = tip.contains("\\n") ? tip.split("\\n")[1] : "";
        String s = first;
        if (!second.isBlank()) {
            s += "; " + second.replace("Jump: ", "flow: ");
        }
        return s;
    }

    private String buildRecommendedNextAction(long safeAutoPatches,
                                              long reviewRequired,
                                              long unpatchable,
                                              List<ResultModel.RiskWarning> warnings) {
        if (safeAutoPatches > 0) {
            return "Apply safe auto-patch" + (safeAutoPatches > 1 ? "es" : "");
        }
        if (reviewRequired > 0) {
            return "Review patch candidates marked TRY / warning, then Try Patch";
        }
        if (warnings != null) {
            for (ResultModel.RiskWarning w : warnings) {
                if (w != null && "STACK_OVERFLOW_MEMCPY".equals(w.id)) {
                    return "Manual fix required: review memcpy stack overflow";
                }
            }
        }
        if (unpatchable > 0) {
            return "Manual review required: unpatchable findings need a human fix";
        }
        return "No action";
    }

    private String buildWhySafeText(ResultModel.Finding f) {
        if (f == null || f.patchPlan == null) {
            return "No patch plan.";
        }
        String confidence = f.patchConfidence != null ? f.patchConfidence : "unknown";
        String action = f.patchPlan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING
                ? ("printf(\"%s\", " + (f.formatExpr != null ? f.formatExpr : "buf") + ")")
                : PatchPresentation.patchAction(f.storageLocation, f.patchPlan);
        String source = f.patchPlan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING
                ? ("Format source: " + (f.formatExpr != null ? f.formatExpr : "unknown"))
                : PatchPresentation.patchDataSource(f.storageLocation, f.patchPlan);
        String tip = PatchPresentation.tooltip(f.patchPlan);

        StringBuilder sb = new StringBuilder();
        sb.append("Rationale (presentation-only, derived from existing fields):\n");
        sb.append("• Patch confidence: ").append(confidence).append("\n");
        if (f.patchWarning != null && !f.patchWarning.isBlank()) {
            sb.append("• Warning: ").append(f.patchWarning).append("\n");
        }
        sb.append("• Effect: ").append(action).append("\n");
        if (source != null && !source.isBlank()) {
            sb.append("• ").append(source).append("\n");
        }
        if (tip != null && !tip.isBlank()) {
            sb.append("• Binary impact (planner output): ").append(tip.replace("\n", " | ")).append("\n");
        }
        if (!isSafeAutoPatch(f)) {
            sb.append("• Note: confidence != safe → treat as review-required\n");
        }
        return sb.toString().trim();
    }

    private String buildUnpatchableText(ResultModel.Finding f) {
        if (f == null) {
            return "Unknown finding.";
        }
        DanglingPointerDetails dp = danglingDetailsOrNull(f);
        if (dp != null) {
            String eligibility = (dp.eligibilityLevel != null && !dp.eligibilityLevel.isBlank()) ? dp.eligibilityLevel : "DROP";
            boolean hasPlan = f.patchPlan != null;
            String action = danglingPatchActionLabel(dp, hasPlan);
            String reason = (dp.eligibilityReason != null && !dp.eligibilityReason.isEmpty())
                    ? dp.eligibilityReason
                    : PatchPresentation.humanRejectReason(f.patchRejectReason);
            StringBuilder sb = new StringBuilder();
            sb.append("Function: ").append(f.function != null ? f.function : "unknown").append("\n");
            sb.append("Call address: ").append(f.callAddress != null ? f.callAddress : (f.freeAddress != null ? f.freeAddress : "unknown")).append("\n");
            if (f.section != null) {
                sb.append("Section: ").append(f.section).append("\n");
            }
            if (f.storageLocation != null) {
                sb.append("Storage: ").append(formatStorage(f.storageLocation)).append("\n");
            }
            sb.append("Patch Eligibility: ").append(eligibility).append("\n");
            sb.append("Patch Action: ").append(action).append("\n");
            if (reason != null && !reason.isBlank()) {
                sb.append("Reason: ").append(reason).append("\n");
            }
            sb.append("Note: Dangling Pointer uses the new eligibility model; patch plan may be absent even when eligible.\n");
            return sb.toString().trim();
        }
        String reason = PatchPresentation.humanRejectReason(f.patchRejectReason);
        StringBuilder sb = new StringBuilder();
        sb.append("Function: ").append(f.function != null ? f.function : "unknown").append("\n");
        sb.append("Call address: ").append(f.callAddress != null ? f.callAddress : (f.freeAddress != null ? f.freeAddress : "unknown")).append("\n");
        if (f.targetSymbol != null) {
            sb.append("Target: ").append(f.targetSymbol).append("\n");
        }
        if (f.section != null) {
            sb.append("Section: ").append(f.section).append("\n");
        }
        if (f.storageLocation != null) {
            sb.append("Storage: ").append(formatStorage(f.storageLocation)).append("\n");
        }

        sb.append("Reason: ").append(reason).append("\n");

        // Impact assessment: derived from existing flags/fields only.
        List<String> impactBits = new ArrayList<>();
        impactBits.add("risk=" + (f.risk != null ? f.risk : "UNKNOWN"));
        impactBits.add("escaped=" + escapedForPresentation(f));
        impactBits.add("nullified=" + f.nullified);
        impactBits.add("danglingSlot=" + f.danglingSlot);
        if (f.overflowReason != null && !f.overflowReason.isBlank()) {
            impactBits.add("overflowReason=" + f.overflowReason);
        }
        sb.append("Impact assessment: ").append(String.join(", ", impactBits)).append("\n");

        sb.append("Future support hint: ").append(futureSupportHint(f.patchRejectReason)).append("\n");
        return sb.toString().trim();
    }

    private DanglingPointerDetails danglingDetailsOrNull(ResultModel.Finding f) {
        if (f == null) {
            return null;
        }
        if (f.details instanceof DanglingPointerDetails dp) {
            return dp;
        }
        // Type string fallback for safety; details is the preferred source.
        return null;
    }

    private String danglingPatchStatusLabel(DanglingPointerDetails dp, boolean hasPlan) {
        if (dp == null) {
            return "Patchable: NO";
        }
        String level = (dp.eligibilityLevel != null && !dp.eligibilityLevel.isBlank()) ? dp.eligibilityLevel : "DROP";
        if ("DROP".equals(level) || !dp.canPatch) {
            return "Patch Skipped";
        }
        if (!hasPlan) {
            return "Patch Eligible (Not Applied)";
        }
        return "Patch Eligible";
    }

    private String danglingPatchActionLabel(DanglingPointerDetails dp, boolean hasPlan) {
        if (dp == null) {
            return "Skipped";
        }
        String level = (dp.eligibilityLevel != null && !dp.eligibilityLevel.isBlank()) ? dp.eligibilityLevel : "DROP";
        if ("DROP".equals(level) || !dp.canPatch) {
            return "Skipped";
        }
        return hasPlan ? "Planned" : "Not Applied";
    }

    private String danglingPatchTooltipHtml(DanglingPointerDetails dp, boolean hasPlan) {
        if (dp == null) {
            return null;
        }
        String level = (dp.eligibilityLevel != null && !dp.eligibilityLevel.isBlank()) ? dp.eligibilityLevel : "DROP";
        String action = danglingPatchActionLabel(dp, hasPlan);
        String reason = (dp.eligibilityReason != null && !dp.eligibilityReason.isEmpty()) ? dp.eligibilityReason : null;
        StringBuilder sb = new StringBuilder();
        sb.append("<html>");
        sb.append("Patch Eligibility: ").append(escapeHtml(level)).append("<br/>");
        sb.append("Patch Action: ").append(escapeHtml(action));
        if (reason != null && !reason.isBlank()) {
            sb.append("<br/>");
            sb.append("Reason: ").append(escapeHtml(reason));
        }
        sb.append("</html>");
        return sb.toString();
    }

    private String escapeHtml(String s) {
        if (s == null) {
            return "";
        }
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }

    private String futureSupportHint(String rawRejectReason) {
        String r = rawRejectReason != null ? rawRejectReason.toLowerCase(Locale.ROOT) : "";
        if (r.contains("scale") || r.contains("scaled")) {
            return "scaled-index rewrite or runtime guard";
        }
        if (r.contains(".eh_frame")) {
            return "alternative patch arena or non-.eh_frame strategy";
        }
        if (r.contains("rel32") || r.contains("out of range") || r.contains("rip")) {
            return "range-extension trampoline or different hook strategy";
        }
        if (r.contains("format") || r.contains("printf")) {
            return "stronger format resolution or safer rewrite strategy";
        }
        if (r.contains("buf") || r.contains("buffer") || r.contains("nbyte")) {
            return "runtime clamp/guard support for more cases";
        }
        return "planner support for this storage form, or add a runtime guard";
    }

    private void openStartupSeccompDialog(AnalysisRunner.Result result, JButton triggerButton) {
        AnalysisContext ctx = result != null ? result.getContext() : null;
        if (binary == null) {
            JOptionPane.showMessageDialog(
                    this,
                    "Startup seccomp patch requires a target ELF binary.",
                    "Seccomp patch unavailable",
                    JOptionPane.WARNING_MESSAGE);
            return;
        }

        JPanel panel = new JPanel();
        panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));
        panel.setBorder(new EmptyBorder(8, 8, 8, 8));

        JTextArea intro = new JTextArea("Select syscall numbers to block at program startup.");
        intro.setEditable(false);
        intro.setOpaque(false);
        intro.setLineWrap(true);
        intro.setWrapStyleWord(true);
        intro.setBorder(new EmptyBorder(0, 0, 8, 0));
        panel.add(intro);

        JPanel commonPanel = new JPanel();
        commonPanel.setLayout(new BoxLayout(commonPanel, BoxLayout.Y_AXIS));
        commonPanel.setOpaque(false);
        LinkedHashMap<SeccompChoice, JCheckBox> boxes = new LinkedHashMap<>();
        for (SeccompChoice choice : commonSeccompChoices()) {
            JCheckBox box = new JCheckBox(choice.label + " (" + choice.number + ")");
            box.setOpaque(false);
            if (choice.defaultSelected) {
                box.setSelected(true);
            }
            boxes.put(choice, box);
            commonPanel.add(box);
        }
        JScrollPane scroll = new JScrollPane(commonPanel);
        scroll.setPreferredSize(new Dimension(320, 180));
        panel.add(scroll);

        JPanel quickActions = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
        quickActions.setOpaque(false);
        JButton selectCommon = new JButton("Select common");
        selectCommon.addActionListener(e -> {
            for (Map.Entry<SeccompChoice, JCheckBox> entry : boxes.entrySet()) {
                entry.getValue().setSelected(entry.getKey().defaultSelected);
            }
        });
        JButton clearAll = new JButton("Clear all");
        clearAll.addActionListener(e -> {
            for (JCheckBox box : boxes.values()) {
                box.setSelected(false);
            }
        });
        quickActions.add(selectCommon);
        quickActions.add(clearAll);
        panel.add(quickActions);

        JTextField extraField = new JTextField();
        extraField.setColumns(24);
        JPanel extraRow = new JPanel(new BorderLayout(8, 0));
        extraRow.setOpaque(false);
        extraRow.setBorder(new EmptyBorder(4, 0, 0, 0));
        extraRow.add(new JLabel("Additional syscall numbers:"), BorderLayout.NORTH);
        extraRow.add(extraField, BorderLayout.CENTER);
        panel.add(extraRow);

        JComboBox<String> actionCombo = new JComboBox<>(new String[]{"Return EPERM", "Kill process"});
        JPanel actionRow = new JPanel(new BorderLayout(8, 0));
        actionRow.setOpaque(false);
        actionRow.setBorder(new EmptyBorder(8, 0, 0, 0));
        actionRow.add(new JLabel("Action:"), BorderLayout.NORTH);
        actionRow.add(actionCombo, BorderLayout.CENTER);
        panel.add(actionRow);

        int choice = JOptionPane.showConfirmDialog(
                this,
                panel,
                "Install seccomp-bpf",
                JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE);
        if (choice != JOptionPane.OK_OPTION) {
            return;
        }

        List<Integer> syscalls = new ArrayList<>();
        for (Map.Entry<SeccompChoice, JCheckBox> entry : boxes.entrySet()) {
            if (entry.getValue().isSelected()) {
                syscalls.add(entry.getKey().number);
            }
        }
        try {
            syscalls.addAll(parseAdditionalSyscalls(extraField.getText()));
        } catch (IllegalArgumentException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Invalid syscall list", JOptionPane.ERROR_MESSAGE);
            return;
        }
        SeccompFilterSpec.Action action = actionCombo.getSelectedIndex() == 1
                ? SeccompFilterSpec.Action.KILL_PROCESS
                : SeccompFilterSpec.Action.ERRNO_EPERM;
        SeccompFilterSpec spec = new SeccompFilterSpec(syscalls, action);
        if (spec.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Select at least one syscall number.", "No syscalls selected", JOptionPane.WARNING_MESSAGE);
            return;
        }

        try {
            PatchPlan plan = UiPatchFacade.planStartupSeccomp(ctx, binary, spec);
            runPatchAsync(plan, triggerButton);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(
                    this,
                    "Failed to build seccomp patch: " + ex.getMessage(),
                    "Seccomp patch unavailable",
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    private List<Integer> parseAdditionalSyscalls(String raw) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        ArrayList<Integer> out = new ArrayList<>();
        String[] parts = raw.split(",");
        for (String part : parts) {
            String trimmed = part != null ? part.trim() : "";
            if (trimmed.isEmpty()) {
                continue;
            }
            try {
                int nr = Integer.parseInt(trimmed);
                if (nr < 0) {
                    throw new NumberFormatException("negative");
                }
                out.add(nr);
            } catch (NumberFormatException ex) {
                throw new IllegalArgumentException("Invalid syscall number: " + trimmed);
            }
        }
        return out;
    }

    private static List<SeccompChoice> commonSeccompChoices() {
        return List.of(
                new SeccompChoice("open", 2, true),
                new SeccompChoice("openat", 257, true),
                new SeccompChoice("openat2", 437, true),
                new SeccompChoice("execve", 59, true),
                new SeccompChoice("execveat", 322, true),
                new SeccompChoice("ptrace", 101, false),
                new SeccompChoice("sendfile", 40, false),
                new SeccompChoice("splice", 275, false),
                new SeccompChoice("copy_file_range", 326, false),
                new SeccompChoice("process_vm_readv", 310, false),
                new SeccompChoice("process_vm_writev", 311, false)
        );
    }

    private static final class SeccompChoice {
        final String label;
        final int number;
        final boolean defaultSelected;

        private SeccompChoice(String label, int number, boolean defaultSelected) {
            this.label = label;
            this.number = number;
            this.defaultSelected = defaultSelected;
        }
    }

    private void runPatchAsync(PatchPlan plan, JButton button) {
        if (plan == null || binary == null) {
            return;
        }
        button.setEnabled(false);
        javax.swing.SwingWorker<UiPatchFacade.ApplyResult, Void> worker = new javax.swing.SwingWorker<>() {
            private List<PatchPlan> inputPlans;
            private List<UiPatchFacade.DecisionView> decided;

            @Override
            protected UiPatchFacade.ApplyResult doInBackground() throws Exception {
                inputPlans = java.util.List.of(plan);
                if (enableExplainUI) {
                    decided = safeSelectForExplain(binary, inputPlans);
                }
                return UiPatchFacade.apply(binary, plan);
            }

            @Override
            protected void done() {
                button.setEnabled(true);
                try {
                    UiPatchFacade.ApplyResult r = get();
                    if (r != null && r.noop) {
                        showNoopDialog(r, inputPlans, decided);
                        return;
                    }
                    File out = r != null ? r.outputElf : null;
                    if (out == null) {
                        JOptionPane.showMessageDialog(ReportDialog.this,
                                "Patch failed: missing output ELF",
                                "Patch failed",
                                JOptionPane.ERROR_MESSAGE);
                        return;
                    }
                    if (enableExplainUI) {
                        showPatchCompleteDialog(out, r, inputPlans, decided);
                    } else {
                        String msg = "Patched ELF written to:\n" + out.getAbsolutePath() + (r != null ? ("\nApplied: " + r.appliedCount) : "");
                        Object[] options = new Object[]{"OK", "Show injected payloads"};
                        int choice = JOptionPane.showOptionDialog(
                                ReportDialog.this,
                                msg,
                                "Patch complete",
                                JOptionPane.DEFAULT_OPTION,
                                JOptionPane.INFORMATION_MESSAGE,
                                null,
                                options,
                                options[0]);
                        if (choice == 1) {
                            showInjectedPayloadsDialog(out, inputPlans);
                        }
                    }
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

    private void runBatchPatchAsync(List<ResultModel.Finding> selected) {
        if (selected == null || selected.isEmpty() || binary == null || patchSelectedButton == null) {
            return;
        }
        patchSelectedButton.setEnabled(false);

        javax.swing.SwingWorker<UiPatchFacade.ApplyResult, Void> worker = new javax.swing.SwingWorker<>() {
            private int appliedCount;
            private java.util.List<PatchPlan> inputPlans;
            private List<UiPatchFacade.DecisionView> decided;

            @Override
            protected UiPatchFacade.ApplyResult doInBackground() throws Exception {
                java.util.ArrayList<PatchPlan> plans = new java.util.ArrayList<>();
                for (ResultModel.Finding f : selected) {
                    if (f == null || f.patchPlan == null) {
                        continue;
                    }
                    plans.add(f.patchPlan);
                }
                inputPlans = java.util.List.copyOf(plans);

                if (enableExplainUI) {
                    decided = safeSelectForExplain(binary, inputPlans);
                }

                UiPatchFacade.ApplyResult r = UiPatchFacade.applyAll(binary, plans);
                appliedCount = r != null ? r.appliedCount : 0;
                return r;
            }

            @Override
            protected void done() {
                updatePatchSelectedState();
                try {
                    UiPatchFacade.ApplyResult r = get();
                    if (r != null && r.noop) {
                        showNoopDialog(r, inputPlans, decided);
                        return;
                    }
                    File out = r != null ? r.outputElf : null;
                    if (out == null) {
                        JOptionPane.showMessageDialog(ReportDialog.this,
                                "Patch failed: missing output ELF",
                                "Patch failed",
                                JOptionPane.ERROR_MESSAGE);
                        return;
                    }
                    if (enableExplainUI) {
                        showPatchCompleteDialog(out, r, inputPlans, decided);
                    } else {
                        String msg = "Patched ELF written to:\n" + out.getAbsolutePath() + "\nApplied: " + appliedCount;
                        Object[] options = new Object[]{"OK", "Show injected payloads"};
                        int choice = JOptionPane.showOptionDialog(
                                ReportDialog.this,
                                msg,
                                "Patch complete",
                                JOptionPane.DEFAULT_OPTION,
                                JOptionPane.INFORMATION_MESSAGE,
                                null,
                                options,
                                options[0]);
                        if (choice == 1) {
                            showInjectedPayloadsDialog(out, inputPlans);
                        }
                    }
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(ReportDialog.this,
                            "Patch failed: " + ex.getMessage(),
                            "Patch failed",
                            JOptionPane.ERROR_MESSAGE);
                }
            }
        };
        worker.execute();
    }

    private void showNoopDialog(UiPatchFacade.ApplyResult r, java.util.List<PatchPlan> inputPlans, List<UiPatchFacade.DecisionView> decided) {
        String message = formatNoopMessage(r);
        if (!enableExplainUI) {
            Object[] options = new Object[]{"OK", "Show rejected patches"};
            int choice = JOptionPane.showOptionDialog(
                    ReportDialog.this,
                    message,
                    "No applicable patches",
                    JOptionPane.DEFAULT_OPTION,
                    JOptionPane.INFORMATION_MESSAGE,
                    null,
                    options,
                    options[0]);
            if (choice == 1) {
                showRejectedPatchesDialog(inputPlans);
            }
            return;
        }

        // Debug-only: include decision explain blocks (read-only).
        JDialog d = new JDialog(this, "No applicable patches", true);
        d.setLayout(new BorderLayout(8, 8));
        d.setPreferredSize(new Dimension(860, 620));

        JPanel content = new JPanel();
        content.setOpaque(false);
        content.setLayout(new BoxLayout(content, BoxLayout.Y_AXIS));
        content.setBorder(new EmptyBorder(10, 10, 10, 10));

        JTextArea head = new JTextArea(message);
        head.setEditable(false);
        head.setOpaque(false);
        head.setLineWrap(true);
        head.setWrapStyleWord(true);
        head.setFont(head.getFont().deriveFont(Font.PLAIN, 12f));
        content.add(head);

        if (decided == null && inputPlans != null) {
            decided = safeSelectForExplain(binary, inputPlans);
        }
        addDecisionExplainBlocks(content, decided);

        d.add(wrapInScroll(content), BorderLayout.CENTER);

        JPanel buttons = new JPanel(new BorderLayout());
        JButton rejected = new JButton("Show rejected patches");
        rejected.addActionListener(e -> {
            d.dispose();
            showRejectedPatchesDialog(inputPlans);
        });
        JButton ok = new JButton("OK");
        ok.addActionListener(e -> d.dispose());
        JPanel right = new JPanel();
        right.add(rejected);
        right.add(ok);
        buttons.add(right, BorderLayout.EAST);
        d.add(buttons, BorderLayout.SOUTH);

        d.pack();
        d.setLocationRelativeTo(this);
        d.setVisible(true);
    }

    private void showPatchCompleteDialog(File out, UiPatchFacade.ApplyResult r, java.util.List<PatchPlan> inputPlans, List<UiPatchFacade.DecisionView> decided) {
        if (out == null) {
            return;
        }
        String msg = "Patched ELF written to:\n" + out.getAbsolutePath() + (r != null ? ("\nApplied: " + r.appliedCount) : "");

        JDialog d = new JDialog(this, "Patch complete", true);
        d.setLayout(new BorderLayout(8, 8));
        d.setPreferredSize(new Dimension(860, 620));

        JPanel content = new JPanel();
        content.setOpaque(false);
        content.setLayout(new BoxLayout(content, BoxLayout.Y_AXIS));
        content.setBorder(new EmptyBorder(10, 10, 10, 10));

        JTextArea head = new JTextArea(msg);
        head.setEditable(false);
        head.setOpaque(false);
        head.setLineWrap(true);
        head.setWrapStyleWord(true);
        head.setFont(head.getFont().deriveFont(Font.PLAIN, 12f));
        content.add(head);

        if (decided == null && inputPlans != null) {
            decided = safeSelectForExplain(binary, inputPlans);
        }
        addDecisionExplainBlocks(content, decided);

        d.add(wrapInScroll(content), BorderLayout.CENTER);

        JPanel buttons = new JPanel(new BorderLayout());
        JButton payloads = new JButton("Show injected payloads");
        payloads.addActionListener(e -> {
            d.dispose();
            showInjectedPayloadsDialog(out, inputPlans);
        });
        JButton ok = new JButton("OK");
        ok.addActionListener(e -> d.dispose());
        JPanel right = new JPanel();
        right.add(payloads);
        right.add(ok);
        buttons.add(right, BorderLayout.EAST);
        d.add(buttons, BorderLayout.SOUTH);

        d.pack();
        d.setLocationRelativeTo(this);
        d.setVisible(true);
    }

    private void addDecisionExplainBlocks(JPanel content, List<UiPatchFacade.DecisionView> decided) {
        if (content == null) {
            return;
        }
        if (decided == null || decided.isEmpty()) {
            content.add(buildMutedLine("(no decision explain available)"));
            return;
        }
        content.add(buildMutedLine("Decision explain (debug-only):"));
        for (UiPatchFacade.DecisionView sp : decided) {
            if (sp == null || sp.selectionStatus == null) {
                continue;
            }
            ExplainBundle b = ExplainBuilder.explainDecision(sp);
            if (b == null || b.entries == null || b.entries.isEmpty()) {
                System.err.println("[explain-ui][warn] decision explain empty: status=" + sp.selectionStatus);
                continue;
            }
            for (ExplainEntry e : b.entries) {
                if (e == null || e.level == null) {
                    System.err.println("[explain-ui][warn] decision explain missing level: status=" + sp.selectionStatus);
                }
            }
            content.add(new ExplainPanel(b));
        }
    }

    private static List<UiPatchFacade.DecisionView> safeSelectForExplain(File currentElf, List<PatchPlan> plans) {
        try {
            return UiPatchFacade.selectForExplain(currentElf, plans);
        } catch (Throwable t) {
            System.err.println("[explain-ui][warn] selector failed for explain: " + t.getMessage());
            return null;
        }
    }

    private static void warnIfExplainMissingForFinding(ResultModel.Finding f, ExplainBundle bundle) {
        if (f == null) {
            return;
        }
        boolean requires = "CONFIRMED".equals(f.confidence)
                && f.evidence != null
                && !f.evidence.isEmpty();
        if (!requires) {
            return;
        }

        int entries = bundle != null && bundle.entries != null ? bundle.entries.size() : 0;
        if (entries < 1) {
            System.err.println("[explain-ui][warn] missing finding explain: kind=" + (f.type != null ? f.type : "unknown") + " evidence=" + f.evidence.size());
            return;
        }
        for (ExplainEntry e : bundle.entries) {
            if (e == null || e.level == null) {
                System.err.println("[explain-ui][warn] finding explain missing level: kind=" + (f.type != null ? f.type : "unknown") + " evidence=" + f.evidence.size());
            }
        }
    }

    private void showRejectedPatchesDialog(java.util.List<PatchPlan> inputPlans) {
        JDialog d = new JDialog(this, "Rejected patches", true);
        d.setLayout(new BorderLayout(8, 8));
        d.setPreferredSize(new Dimension(860, 620));

        String text = UiPatchFacade.buildRejectedPayloadReport(binary, inputPlans);
        JTextArea area = new JTextArea(text);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        area.setEditable(false);
        area.setLineWrap(false);

        JScrollPane scroll = new JScrollPane(area);
        d.add(scroll, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new BorderLayout());
        JButton copy = new JButton("Copy");
        copy.addActionListener(e -> copyToClipboard(text));
        JButton close = new JButton("Close");
        close.addActionListener(e -> d.dispose());

        JPanel right = new JPanel();
        right.add(copy);
        right.add(close);
        buttons.add(right, BorderLayout.EAST);
        d.add(buttons, BorderLayout.SOUTH);

        d.pack();
        d.setLocationRelativeTo(this);
        d.setVisible(true);
    }

    private void showInjectedPayloadsDialog(File patchedElf, java.util.List<PatchPlan> inputPlans) {
        if (patchedElf == null || !patchedElf.isFile()) {
            JOptionPane.showMessageDialog(this,
                    "Missing patched ELF file",
                    "Injected payloads",
                    JOptionPane.ERROR_MESSAGE);
            return;
        }

        JDialog d = new JDialog(this, "Injected payloads", true);
        d.setLayout(new BorderLayout(8, 8));
        d.setPreferredSize(new Dimension(860, 620));

        String text = UiPatchFacade.buildInjectedPayloadReport(patchedElf, inputPlans);
        JTextArea area = new JTextArea(text);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        area.setEditable(false);
        area.setLineWrap(false);

        JScrollPane scroll = new JScrollPane(area);
        d.add(scroll, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new BorderLayout());
        JButton copy = new JButton("Copy");
        copy.addActionListener(e -> copyToClipboard(text));
        JButton close = new JButton("Close");
        close.addActionListener(e -> d.dispose());

        JPanel right = new JPanel();
        right.add(copy);
        right.add(close);
        buttons.add(right, BorderLayout.EAST);
        d.add(buttons, BorderLayout.SOUTH);

        d.pack();
        d.setLocationRelativeTo(this);
        d.setVisible(true);
    }

    private static String formatNoopMessage(UiPatchFacade.ApplyResult r) {
        StringBuilder sb = new StringBuilder();
        sb.append("All detected patch candidates were safely skipped.\n\n");

        sb.append("Reason:\n");
        if (r != null && r.dropReasons != null && !r.dropReasons.isEmpty()) {
            for (var e : r.dropReasons.entrySet()) {
                String reason = e.getKey();
                Integer count = e.getValue();
                sb.append("• ").append(reason);
                if (count != null && count > 1) {
                    sb.append(" (x").append(count).append(")");
                }
                sb.append("\n");

                String detail = (r.dropReasonDetails != null) ? r.dropReasonDetails.get(reason) : null;
                if (detail != null && !detail.isBlank()) {
                    // Indent multi-line details for readability.
                    for (String line : detail.split("\\n")) {
                        if (line == null || line.isBlank()) {
                            continue;
                        }
                        sb.append("    ").append(line).append("\n");
                    }
                } else if ("arena_budget_exceeded".equals(reason)) {
                    // Backwards-compatible hint when detailed numbers are unavailable.
                    sb.append("    hint=eh_frame has insufficient space\n");
                }
            }
        } else {
            sb.append("• No applicable patches\n");
        }

        sb.append("\nWhat this means:\n");
        sb.append("• Analysis completed successfully\n");
        sb.append("• The binary is not safely patchable using the current arena strategy\n\n");

        sb.append("Suggestions:\n");
        sb.append("• Patch the original (unmodified) ELF\n");
        sb.append("• Enable another patch strategy (e.g. free-hook / shadow table)\n");
        sb.append("• Use analysis-only mode to inspect candidates\n");

        return sb.toString();
    }

    private List<ResultModel.Finding> collectSelectedFindings() {
        return patchSelections.entrySet().stream()
                .filter(e -> e.getValue() != null && e.getValue().isSelected())
                .map(Map.Entry::getKey)
                .collect(Collectors.toList());
    }

    private void updatePatchSelectedState() {
        if (patchSelectedButton == null) {
            return;
        }
        boolean any = patchSelections.values().stream().anyMatch(JCheckBox::isSelected);
        patchSelectedButton.setEnabled(any);
    }

    private JPanel buildRawJson(AnalysisRunner.Result result) {
        JPanel panel = new JPanel(new BorderLayout(4, 4));
        panel.setOpaque(false);
        JPanel header = new JPanel(new BorderLayout(6, 6));
        header.setOpaque(false);
        JLabel label = new JLabel("Raw JSON output");
        label.setFont(label.getFont().deriveFont(Font.BOLD));
        header.add(label, BorderLayout.WEST);
        JButton copy = new JButton("Copy JSON");
        copy.addActionListener(e -> copyToClipboard(result != null ? result.getJson() : null));
        JButton toggle = new JButton("Show JSON");
        JPanel right = new JPanel();
        right.setOpaque(false);
        right.setLayout(new BoxLayout(right, BoxLayout.X_AXIS));
        right.add(toggle);
        right.add(javax.swing.Box.createHorizontalStrut(8));
        right.add(copy);
        header.add(right, BorderLayout.EAST);
        panel.add(header, BorderLayout.NORTH);

        JTextArea area = new JTextArea();
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        area.setEditable(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setRows(5);

        JScrollPane scroll = new JScrollPane(area);

        // Collapsible by default to reduce vertical clutter.
        scroll.setVisible(false);
        toggle.addActionListener(e -> {
            boolean now = !scroll.isVisible();
            if (now && area.getText().isEmpty()) {
                String json = result != null ? result.getJson() : null;
                area.setText(prettyPrintJsonForDisplay(json));
                area.setCaretPosition(0);
            }
            scroll.setVisible(now);
            toggle.setText(now ? "Hide JSON" : "Show JSON");
            panel.revalidate();
            panel.repaint();
        });

        panel.add(scroll, BorderLayout.CENTER);
        return panel;
    }

    private String prettyPrintJsonForDisplay(String raw) {
        if (raw == null || raw.isBlank()) {
            return raw;
        }
        // Presentation-only pretty printer: preserves key ordering/values by not parsing or re-serializing.
        StringBuilder out = new StringBuilder(raw.length() + 128);
        int indent = 0;
        boolean inString = false;
        boolean escape = false;

        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);

            if (inString) {
                out.append(c);
                if (escape) {
                    escape = false;
                } else if (c == '\\') {
                    escape = true;
                } else if (c == '"') {
                    inString = false;
                }
                continue;
            }

            // Skip existing whitespace outside strings.
            if (Character.isWhitespace(c)) {
                continue;
            }

            switch (c) {
                case '"':
                    inString = true;
                    out.append(c);
                    break;
                case '{':
                case '[':
                    out.append(c);
                    out.append('\n');
                    indent++;
                    appendIndent(out, indent);
                    break;
                case '}':
                case ']':
                    out.append('\n');
                    indent = Math.max(0, indent - 1);
                    appendIndent(out, indent);
                    out.append(c);
                    break;
                case ',':
                    out.append(c);
                    out.append('\n');
                    appendIndent(out, indent);
                    break;
                case ':':
                    out.append(": ");
                    break;
                default:
                    out.append(c);
                    break;
            }
        }
        return out.toString();
    }

    private void appendIndent(StringBuilder out, int indent) {
        for (int i = 0; i < indent; i++) {
            out.append("  ");
        }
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

    private String formatReport(ResultModel model) {
        if (model == null) {
            return "";
        }
        List<ResultModel.Finding> visibleFindings = filterVisibleFindings(model.getFindings());
        List<ResultModel.RiskWarning> visibleWarnings = filterVisibleWarnings(visibleFindings, model.getRiskWarnings());
        StringBuilder sb = new StringBuilder();
        sb.append(formatFindings(visibleFindings));
        String risks = formatRiskWarnings(visibleWarnings);
        if (!risks.isBlank()) {
            sb.append("\n").append(risks);
        }
        return sb.toString();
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
                    .append(" | Escaped: ").append(escapedForPresentation(f))
                    .append(" | Nullified: ").append(f.nullified)
                    .append(" | Dangling slot: ").append(f.danglingSlot)
                    .append("\n");
        }
        return sb.toString();
    }

    private boolean escapedForPresentation(ResultModel.Finding f) {
        if (f == null) {
            return false;
        }
        if (f.details instanceof DanglingPointerDetails d) {
            return d.escaped;
        }
        return f.escaped;
    }

    private String formatRiskWarnings(List<ResultModel.RiskWarning> warnings) {
        if (warnings == null || warnings.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("=== Security Risk Warnings ===\n");
        for (ResultModel.RiskWarning w : warnings) {
            if (w == null) {
                continue;
            }
            String dstSize = mapValue(w.details, "dst_size");
            String maxLen = mapValue(w.details, "max_len");
            String confidence = mapValue(w.details, "confidence");
            sb.append(w.id != null ? w.id : "UNKNOWN")
                    .append(" | Risk: ").append(w.severity != null ? w.severity : "UNKNOWN")
                    .append(" | Function: ").append(w.function != null ? w.function : "unknown")
                    .append(" | Call: ").append(w.callAddress != null ? w.callAddress : "unknown")
                    .append("\n");
            sb.append("  memcpy(dest[").append(dstSize).append("], len), maxLen=")
                    .append(maxLen).append(" (user-controlled)\n");
            sb.append("  Confidence: ").append(confidence).append("\n");
        }
        return sb.toString();
    }

    private String mapValue(java.util.Map<String, Object> map, String key) {
        if (map == null || key == null) {
            return "unknown";
        }
        Object value = map.get(key);
        if (value == null) {
            return "unknown";
        }
        return String.valueOf(value);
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

    private JComponent buildRiskHeader(String type, String risk, String tail, String tooltipHtml) {
        JPanel header = new JPanel();
        header.setOpaque(false);
        header.setLayout(new BoxLayout(header, BoxLayout.X_AXIS));

        JLabel left = new JLabel(type + "  |  Risk: ");
        JLabel mid = new JLabel(risk != null ? risk : "UNKNOWN");
        JLabel right = new JLabel(tail != null ? tail : "");

        Font font = left.getFont().deriveFont(Font.BOLD, 12f);
        left.setFont(font);
        mid.setFont(font);
        right.setFont(font);

        mid.setForeground(riskColor(mid.getForeground(), risk));

        header.add(left);
        header.add(mid);
        header.add(right);

        if (tooltipHtml != null) {
            header.setToolTipText(tooltipHtml);
        }
        return header;
    }

    private Color riskColor(Color fallback, String risk) {
        if (risk == null) {
            return fallback;
        }
        String v = risk.trim().toUpperCase();
        if ("WARN".equals(v)) {
            return new Color(200, 155, 60);
        }
        if ("HIGH".equals(v)) {
            return new Color(210, 90, 90);
        }
        return fallback;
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
