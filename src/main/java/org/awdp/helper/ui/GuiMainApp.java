package org.awdp.helper.ui;

import org.awdp.helper.*;
import org.awdp.helper.types.AddressStyle;

import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.datatransfer.DataFlavor;
import java.awt.dnd.DnDConstants;
import java.awt.dnd.DropTarget;
import java.awt.dnd.DropTargetAdapter;
import java.awt.dnd.DropTargetDragEvent;
import java.awt.dnd.DropTargetDropEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.ButtonGroup;
import javax.swing.JFrame;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.Timer;
import javax.swing.JToggleButton;
import javax.swing.UIManager;
import javax.swing.border.EmptyBorder;

/**
 * Desktop entry point that wraps the existing headless analyzer with a simple Swing UI.
 */
public class GuiMainApp extends JFrame {

    private static final Color APP_BG = new Color(245, 247, 252);
    private static final Color CARD_BG = new Color(255, 255, 255);
    private static final Color CARD_BORDER = new Color(210, 218, 230);
    private static final Color MUTED_TEXT = new Color(95, 106, 122);
    private static final Color PROGRESS_TRACK = new Color(228, 234, 244);
    private static final Color PROGRESS_FILL = new Color(74, 122, 201);
    private static final Color DROP_FILL_IDLE = new Color(235, 240, 248);
    private static final Color DROP_FILL_ACTIVE = new Color(220, 230, 244);
    private static final Color DROP_BORDER_IDLE = new Color(180, 196, 214);
    private static final Color DROP_BORDER_ACTIVE = new Color(126, 154, 192);
    private static final Color CONTROL_BG = new Color(250, 251, 254);
    private static final Color SEGMENT_BG = new Color(236, 240, 247);
    private static final Color SEGMENT_ACTIVE_BG = new Color(74, 122, 201);
    private static final Color SEGMENT_ACTIVE_FG = new Color(255, 255, 255);
    private static final Color SEGMENT_IDLE_FG = new Color(61, 72, 88);
    private static final int DROP_ANIMATION_STEP_MS = 16;
    private static final float DROP_ANIMATION_LERP = 0.28f;

    private final JLabel statusLabel = new JLabel("Ready.");
    private final JLabel pathLabel = new JLabel("No file selected");
    private final JLabel progressValueLabel = new JLabel("");
    private final JProgressBar progressBar = new JProgressBar(0, 100);
    private final RoundedPanel dropPanel = new RoundedPanel(18, DROP_FILL_IDLE, DROP_BORDER_IDLE);
    private final SegmentButton ghidraStyleButton = new SegmentButton("GHIDRA");
    private final SegmentButton idaStyleButton = new SegmentButton("IDA");
    private final Timer dropPanelAnimationTimer;
    private volatile boolean busy = false;

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            setSystemLookAndFeel();
            GuiMainApp frame = new GuiMainApp();
            frame.setVisible(true);
        });
    }

    public GuiMainApp() {
        super("Vulnability Scanner / Patcher");
        dropPanelAnimationTimer = new Timer(DROP_ANIMATION_STEP_MS, e -> animateDropPanel());
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setPreferredSize(new Dimension(720, 480));
        setLayout(new BorderLayout(12, 12));

        JPanel content = new JPanel(new BorderLayout(8, 8));
        content.setBorder(new EmptyBorder(12, 12, 12, 12));
        content.setBackground(APP_BG);

        JPanel header = buildHeader();
        content.add(header, BorderLayout.NORTH);

        configureDropPanel();
        content.add(dropPanel, BorderLayout.CENTER);

        JPanel infoCard = buildInfoCard();
        content.add(infoCard, BorderLayout.SOUTH);

        add(content, BorderLayout.CENTER);
        pack();
        setLocationRelativeTo(null);
    }

    private JPanel buildHeader() {
        JPanel header = new JPanel(new BorderLayout(12, 8));
        header.setOpaque(false);

        JPanel titles = new JPanel();
        titles.setOpaque(false);
        titles.setLayout(new BoxLayout(titles, BoxLayout.Y_AXIS));

        JLabel title = new JLabel("Vulnability Scanner / Patcher");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 18f));
        titles.add(title);

        JLabel subtitle = new JLabel("Drop an ELF binary into the panel below, or click to browse.");
        subtitle.setForeground(MUTED_TEXT);
        subtitle.setFont(subtitle.getFont().deriveFont(Font.PLAIN, 12f));
        titles.add(Box.createVerticalStrut(2));
        titles.add(subtitle);

        header.add(titles, BorderLayout.CENTER);

        JPanel controls = new JPanel();
        controls.setOpaque(false);
        controls.setLayout(new BoxLayout(controls, BoxLayout.Y_AXIS));
        JLabel styleLabel = new JLabel("Style");
        styleLabel.setForeground(MUTED_TEXT);
        styleLabel.setFont(styleLabel.getFont().deriveFont(Font.PLAIN, 11f));
        styleLabel.setAlignmentX(LEFT_ALIGNMENT);
        JPanel styleSwitch = buildStyleSwitch();
        styleSwitch.setAlignmentX(LEFT_ALIGNMENT);
        controls.add(styleLabel);
        controls.add(Box.createVerticalStrut(4));
        controls.add(styleSwitch);
        header.add(controls, BorderLayout.EAST);

        return header;
    }

    private JPanel buildStyleSwitch() {
        ButtonGroup group = new ButtonGroup();
        group.add(ghidraStyleButton);
        group.add(idaStyleButton);
        ghidraStyleButton.setSelected(true);

        configureStyleButton(ghidraStyleButton);
        configureStyleButton(idaStyleButton);
        refreshStyleButtons();

        ghidraStyleButton.addActionListener(e -> refreshStyleButtons());
        idaStyleButton.addActionListener(e -> refreshStyleButtons());

        RoundedPanel switchPanel = new RoundedPanel(16, SEGMENT_BG, CARD_BORDER);
        switchPanel.setLayout(new java.awt.GridLayout(1, 2, 4, 0));
        switchPanel.setBorder(new EmptyBorder(4, 4, 4, 4));
        switchPanel.setMaximumSize(new Dimension(168, 38));
        switchPanel.setPreferredSize(new Dimension(168, 38));
        switchPanel.add(ghidraStyleButton);
        switchPanel.add(idaStyleButton);
        return switchPanel;
    }

    private void configureStyleButton(JToggleButton button) {
        button.setUI(new javax.swing.plaf.basic.BasicButtonUI());
        button.setFocusPainted(false);
        button.setFocusable(false);
        button.setContentAreaFilled(false);
        button.setBorderPainted(false);
        button.setOpaque(false);
        button.setBorder(BorderFactory.createEmptyBorder(6, 12, 6, 12));
        button.setFont(button.getFont().deriveFont(Font.BOLD, 12f));
    }

    private void refreshStyleButtons() {
        styleButtonState(ghidraStyleButton, ghidraStyleButton.isSelected());
        styleButtonState(idaStyleButton, idaStyleButton.isSelected());
    }

    private void styleButtonState(JToggleButton button, boolean selected) {
        button.setBackground(selected ? SEGMENT_ACTIVE_BG : CONTROL_BG);
        button.setForeground(selected ? SEGMENT_ACTIVE_FG : SEGMENT_IDLE_FG);
        button.repaint();
    }

    private AddressStyle selectedAddressStyle() {
        return idaStyleButton.isSelected() ? AddressStyle.IDA : AddressStyle.GHIDRA;
    }

    private JPanel buildInfoCard() {
        JPanel card = new JPanel();
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setBackground(CARD_BG);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(CARD_BORDER),
                new EmptyBorder(10, 10, 10, 10)));

        JLabel pathTitle = new JLabel("Selected file");
        pathTitle.setForeground(MUTED_TEXT);
        pathTitle.setFont(pathTitle.getFont().deriveFont(Font.PLAIN, 11f));
        pathTitle.setAlignmentX(LEFT_ALIGNMENT);
        card.add(pathTitle);
        card.add(Box.createVerticalStrut(2));

        pathLabel.setFont(pathLabel.getFont().deriveFont(Font.BOLD, 12f));
        pathLabel.setAlignmentX(LEFT_ALIGNMENT);
        card.add(pathLabel);

        card.add(Box.createVerticalStrut(8));

        JLabel statusTitle = new JLabel("Status");
        statusTitle.setForeground(MUTED_TEXT);
        statusTitle.setFont(statusTitle.getFont().deriveFont(Font.PLAIN, 11f));
        statusTitle.setAlignmentX(LEFT_ALIGNMENT);
        card.add(statusTitle);
        card.add(Box.createVerticalStrut(4));

        JPanel statusRow = new JPanel(new BorderLayout(8, 0));
        statusRow.setOpaque(false);
        statusRow.setAlignmentX(LEFT_ALIGNMENT);
        statusLabel.setFont(statusLabel.getFont().deriveFont(Font.BOLD, 12f));
        statusRow.add(statusLabel, BorderLayout.CENTER);

        progressValueLabel.setForeground(MUTED_TEXT);
        progressValueLabel.setFont(progressValueLabel.getFont().deriveFont(Font.PLAIN, 11f));
        progressValueLabel.setVisible(false);
        statusRow.add(progressValueLabel, BorderLayout.EAST);
        card.add(statusRow);

        card.add(Box.createVerticalStrut(6));

        progressBar.setStringPainted(false);
        progressBar.setBorderPainted(false);
        progressBar.setBackground(PROGRESS_TRACK);
        progressBar.setForeground(PROGRESS_FILL);
        progressBar.setPreferredSize(new Dimension(240, 8));
        progressBar.setMaximumSize(new Dimension(Integer.MAX_VALUE, 8));
        progressBar.setAlignmentX(LEFT_ALIGNMENT);
        progressBar.setValue(0);
        progressBar.setVisible(false);
        card.add(progressBar);

        return card;
    }

    private static void setSystemLookAndFeel() {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
            // Fall back to default if system L&F cannot be loaded.
        }
    }

    private void configureDropPanel() {
        dropPanel.setLayout(new BorderLayout());
        dropPanel.setBorder(new EmptyBorder(30, 30, 30, 30));
        JLabel instructions = new JLabel(
                "<html><center><b>Drop ELF binary here</b><br/>or click to browse</center></html>",
                JLabel.CENTER);
        instructions.setFont(instructions.getFont().deriveFont(Font.PLAIN, 18f));
        instructions.setForeground(new Color(60, 72, 90));
        dropPanel.add(instructions, BorderLayout.CENTER);

        dropPanel.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseEntered(MouseEvent e) {
                if (!busy) {
                    setDropPanelActive(true);
                }
            }

            @Override
            public void mouseExited(MouseEvent e) {
                if (!busy) {
                    setDropPanelActive(false);
                }
            }

            @Override
            public void mouseClicked(MouseEvent e) {
                if (!busy) {
                    openFileChooser();
                }
            }
        });

        new DropTarget(dropPanel, new DropTargetAdapter() {
            @Override
            public void dragEnter(DropTargetDragEvent dtde) {
                if (canAccept(dtde)) {
                    setDropPanelActive(true);
                    dtde.acceptDrag(DnDConstants.ACTION_COPY);
                } else {
                    setDropPanelActive(false);
                    dtde.rejectDrag();
                }
            }

            @Override
            public void dragExit(java.awt.dnd.DropTargetEvent dte) {
                if (!busy) {
                    setDropPanelActive(false);
                }
            }

            @Override
            public void drop(DropTargetDropEvent dtde) {
                if (!canAccept(dtde)) {
                    setDropPanelActive(false);
                    dtde.rejectDrop();
                    return;
                }
                dtde.acceptDrop(DnDConstants.ACTION_COPY);
                try {
                    Object transferData = dtde.getTransferable().getTransferData(DataFlavor.javaFileListFlavor);
                    if (transferData instanceof List) {
                        List<?> files = (List<?>) transferData;
                        if (!files.isEmpty() && files.get(0) instanceof File) {
                            handleSelectedFile((File) files.get(0));
                            dtde.dropComplete(true);
                            setDropPanelActive(false);
                            return;
                        }
                    }
                    dtde.dropComplete(false);
                    setDropPanelActive(false);
                } catch (Exception ex) {
                    dtde.dropComplete(false);
                    setDropPanelActive(false);
                    showError("Failed to read dropped file: " + ex.getMessage(), ex);
                }
            }
        });
    }

    private boolean canAccept(DropTargetDragEvent event) {
        return !busy && event.isDataFlavorSupported(DataFlavor.javaFileListFlavor);
    }

    private boolean canAccept(DropTargetDropEvent event) {
        return !busy && event.isDataFlavorSupported(DataFlavor.javaFileListFlavor);
    }

    private void openFileChooser() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Select ELF binary");
        chooser.setFileSelectionMode(JFileChooser.FILES_ONLY);
        chooser.setAcceptAllFileFilterUsed(true);
        int result = chooser.showOpenDialog(this);
        if (result == JFileChooser.APPROVE_OPTION) {
            handleSelectedFile(chooser.getSelectedFile());
        }
    }

    private void handleSelectedFile(File file) {
        if (file == null) {
            return;
        }
        if (!file.exists() || !file.isFile()) {
            showError("Selected path is not a file: " + file.getAbsolutePath(), null);
            return;
        }
        if (!isElfFile(file)) {
            JOptionPane.showMessageDialog(this,
                    "The selected file does not look like an ELF binary.\n" +
                            "Accepted files: .elf, extensionless executables, or ELF executables.",
                    "Unsupported file",
                    JOptionPane.WARNING_MESSAGE);
            return;
        }
        pathLabel.setText(file.getAbsolutePath());
        startAnalysis(file);
    }

    private boolean isElfFile(File file) {
        try (FileInputStream in = new FileInputStream(file)) {
            byte[] magic = new byte[4];
            int read = in.read(magic);
            if (read == 4 && magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') {
                return true;
            }
        } catch (IOException ignored) {
            // fall through to false
        }
        String lower = file.getName().toLowerCase();
        return lower.endsWith(".elf");
    }

    private void startAnalysis(File file) {
        busy = true;
        dropPanel.setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));
        setDropPanelActive(false);
        statusLabel.setText("Analyzing " + file.getName() + " ...");
        progressValueLabel.setVisible(true);
        progressValueLabel.setText("0%");
        progressBar.setVisible(true);
        progressBar.setValue(0);

        SwingWorker<AnalysisRunner.Result, Void> worker = new SwingWorker<>() {
            @Override
            protected AnalysisRunner.Result doInBackground() throws Exception {
                AddressStyle style = selectedAddressStyle();
                return new AnalysisRunner().analyze(file, style, (percent, message) -> {
                    setProgress(percent);
                    SwingUtilities.invokeLater(() -> updateProgressUi(file, percent, message));
                });
            }

            @Override
            protected void done() {
                busy = false;
                dropPanel.setCursor(Cursor.getDefaultCursor());
                setDropPanelActive(false);
                try {
                    AnalysisRunner.Result result = get();
                    statusLabel.setText("Analysis complete.");
                    progressValueLabel.setVisible(true);
                    progressValueLabel.setText("100%");
                    progressBar.setValue(100);
                    boolean enableExplainUI = Boolean.getBoolean("awdp.debug.explain");
                    ReportDialog dialog = new ReportDialog(GuiMainApp.this, file, result, enableExplainUI);
                    dialog.setVisible(true);
                } catch (Exception e) {
                    statusLabel.setText("Analysis failed.");
                    progressValueLabel.setVisible(false);
                    progressBar.setValue(0);
                    showError("Analysis failed: " + e.getMessage(), e);
                } finally {
                    progressValueLabel.setVisible(false);
                    progressBar.setVisible(false);
                }
            }
        };
        worker.addPropertyChangeListener(evt -> {
            if ("progress".equals(evt.getPropertyName()) && evt.getNewValue() instanceof Integer percent) {
                progressBar.setValue(percent);
            }
        });
        worker.execute();
    }

    private void updateProgressUi(File file, int percent, String message) {
        String safeMessage = (message == null || message.isBlank()) ? "Analyzing" : message;
        statusLabel.setText(safeMessage);
        progressValueLabel.setVisible(true);
        progressValueLabel.setText(percent + "%");
        progressBar.setValue(percent);
        if (file != null) {
            pathLabel.setText(file.getAbsolutePath());
        }
    }

    private void setDropPanelActive(boolean active) {
        dropPanel.setTargetColors(active ? DROP_FILL_ACTIVE : DROP_FILL_IDLE,
                active ? DROP_BORDER_ACTIVE : DROP_BORDER_IDLE);
        if (!dropPanelAnimationTimer.isRunning()) {
            dropPanelAnimationTimer.start();
        }
    }

    private void animateDropPanel() {
        boolean changed = dropPanel.stepTowardTarget(DROP_ANIMATION_LERP);
        if (!changed) {
            dropPanelAnimationTimer.stop();
        }
    }

    private static Color lerpColor(Color from, Color to, float t) {
        int r = Math.round(from.getRed() + (to.getRed() - from.getRed()) * t);
        int g = Math.round(from.getGreen() + (to.getGreen() - from.getGreen()) * t);
        int b = Math.round(from.getBlue() + (to.getBlue() - from.getBlue()) * t);
        return new Color(r, g, b);
    }

    private void showError(String message, Exception e) {
        StringBuilder text = new StringBuilder();
        if (message != null && !message.isBlank()) {
            text.append(message);
        }
        if (e != null) {
            if (text.length() > 0) {
                text.append("\n\n");
            }
            StringWriter sw = new StringWriter();
            e.printStackTrace(new PrintWriter(sw));
            text.append(sw);
        }

        JTextArea area = new JTextArea(text.toString());
        area.setEditable(false);
        area.setLineWrap(false);
        area.setWrapStyleWord(false);
        area.setCaretPosition(0);

        JPopupMenu menu = new JPopupMenu();
        JMenuItem copy = new JMenuItem("Copy");
        copy.addActionListener(ev -> area.copy());
        menu.add(copy);
        area.setComponentPopupMenu(menu);

        JScrollPane scroll = new JScrollPane(area);
        scroll.setPreferredSize(new Dimension(780, 420));

        JOptionPane.showMessageDialog(this, scroll, "Error", JOptionPane.ERROR_MESSAGE);
        if (e != null) {
            e.printStackTrace();
        }
    }

    /**
     * Simple rounded rectangle panel to soften the UI without external deps.
     */
    private static class RoundedPanel extends JPanel {
        private final int arc;
        private Color fillColor;
        private Color strokeColor;
        private Color targetFillColor;
        private Color targetStrokeColor;

        RoundedPanel(int arc, Color fillColor, Color strokeColor) {
            this.arc = arc;
            this.fillColor = fillColor;
            this.strokeColor = strokeColor;
            this.targetFillColor = fillColor;
            this.targetStrokeColor = strokeColor;
            setOpaque(false);
        }

        void setTargetColors(Color fillColor, Color strokeColor) {
            this.targetFillColor = fillColor;
            this.targetStrokeColor = strokeColor;
        }

        boolean stepTowardTarget(float t) {
            if (targetFillColor == null || targetStrokeColor == null) {
                return false;
            }
            boolean fillDone = fillColor.equals(targetFillColor);
            boolean strokeDone = strokeColor.equals(targetStrokeColor);
            if (fillDone && strokeDone) {
                return false;
            }
            fillColor = fillDone ? targetFillColor : lerpColor(fillColor, targetFillColor, t);
            strokeColor = strokeDone ? targetStrokeColor : lerpColor(strokeColor, targetStrokeColor, t);
            if (colorDistance(fillColor, targetFillColor) <= 2) {
                fillColor = targetFillColor;
            }
            if (colorDistance(strokeColor, targetStrokeColor) <= 2) {
                strokeColor = targetStrokeColor;
            }
            repaint();
            return true;
        }

        private static int colorDistance(Color a, Color b) {
            return Math.abs(a.getRed() - b.getRed())
                    + Math.abs(a.getGreen() - b.getGreen())
                    + Math.abs(a.getBlue() - b.getBlue());
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int w = getWidth();
            int h = getHeight();
            g2.setColor(fillColor);
            g2.fillRoundRect(0, 0, w - 1, h - 1, arc, arc);
            g2.setColor(strokeColor);
            g2.setStroke(new BasicStroke(2f));
            g2.drawRoundRect(1, 1, w - 3, h - 3, arc, arc);
            g2.dispose();
        }
    }

    private static class SegmentButton extends JToggleButton {
        private static final int ARC = 12;

        SegmentButton(String text) {
            super(text);
            setRolloverEnabled(true);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);

            Color fill = getBackground();
            if (!isSelected() && getModel().isRollover()) {
                fill = lerpColor(fill, SEGMENT_ACTIVE_BG, 0.12f);
            }
            g2.setColor(fill);
            g2.fillRoundRect(0, 0, getWidth(), getHeight(), ARC, ARC);

            Font font = getFont();
            g2.setFont(font);
            g2.setColor(getForeground());
            java.awt.FontMetrics fm = g2.getFontMetrics(font);
            int textX = (getWidth() - fm.stringWidth(getText())) / 2;
            int textY = (getHeight() - fm.getHeight()) / 2 + fm.getAscent();
            g2.drawString(getText(), textX, textY);
            g2.dispose();
        }
    }
}
