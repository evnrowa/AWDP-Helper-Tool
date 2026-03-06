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
import javax.swing.JComboBox;
import javax.swing.JFrame;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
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

    private final JLabel statusLabel = new JLabel("Ready.");
    private final JLabel pathLabel = new JLabel("No file selected");
    private final RoundedPanel dropPanel = new RoundedPanel(18, new Color(235, 240, 248), new Color(180, 196, 214));
    private final JComboBox<AddressStyle> styleCombo = new JComboBox<>(AddressStyle.values());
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

        JPanel controls = new JPanel(new BorderLayout(6, 0));
        controls.setOpaque(false);
        JLabel styleLabel = new JLabel("Style");
        styleLabel.setForeground(MUTED_TEXT);
        controls.add(styleLabel, BorderLayout.WEST);
        styleCombo.setSelectedItem(AddressStyle.GHIDRA);
        controls.add(styleCombo, BorderLayout.EAST);
        header.add(controls, BorderLayout.EAST);

        return header;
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
        card.add(pathTitle);
        card.add(Box.createVerticalStrut(2));

        pathLabel.setFont(pathLabel.getFont().deriveFont(Font.BOLD, 12f));
        card.add(pathLabel);

        card.add(Box.createVerticalStrut(8));

        JLabel statusTitle = new JLabel("Status");
        statusTitle.setForeground(MUTED_TEXT);
        statusTitle.setFont(statusTitle.getFont().deriveFont(Font.PLAIN, 11f));
        card.add(statusTitle);
        card.add(Box.createVerticalStrut(2));

        statusLabel.setFont(statusLabel.getFont().deriveFont(Font.PLAIN, 12f));
        card.add(statusLabel);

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
                    dtde.acceptDrag(DnDConstants.ACTION_COPY);
                } else {
                    dtde.rejectDrag();
                }
            }

            @Override
            public void drop(DropTargetDropEvent dtde) {
                if (!canAccept(dtde)) {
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
                            return;
                        }
                    }
                    dtde.dropComplete(false);
                } catch (Exception ex) {
                    dtde.dropComplete(false);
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
        statusLabel.setText("Analyzing " + file.getName() + " ...");

        SwingWorker<AnalysisRunner.Result, Void> worker = new SwingWorker<>() {
            @Override
            protected AnalysisRunner.Result doInBackground() throws Exception {
                AddressStyle style = (AddressStyle) styleCombo.getSelectedItem();
                if (style == null) {
                    style = AddressStyle.GHIDRA;
                }
                return new AnalysisRunner().analyze(file, style);
            }

            @Override
            protected void done() {
                busy = false;
                dropPanel.setCursor(Cursor.getDefaultCursor());
                try {
                    AnalysisRunner.Result result = get();
                    statusLabel.setText("Analysis complete.");
                    boolean enableExplainUI = Boolean.getBoolean("awdp.debug.explain");
                    ReportDialog dialog = new ReportDialog(GuiMainApp.this, file, result, enableExplainUI);
                    dialog.setVisible(true);
                } catch (Exception e) {
                    statusLabel.setText("Analysis failed.");
                    showError("Analysis failed: " + e.getMessage(), e);
                }
            }
        };
        worker.execute();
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
        private final Color fillColor;
        private final Color strokeColor;

        RoundedPanel(int arc, Color fillColor, Color strokeColor) {
            this.arc = arc;
            this.fillColor = fillColor;
            this.strokeColor = strokeColor;
            setOpaque(false);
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
}
