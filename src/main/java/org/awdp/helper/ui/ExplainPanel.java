package org.awdp.helper.ui;

import org.awdp.helper.*;

import java.awt.BorderLayout;
import java.awt.Font;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JToggleButton;
import javax.swing.SwingConstants;
import javax.swing.UIManager;
import javax.swing.border.EmptyBorder;

/**
 * Debug-only, read-only explain view.
 *
 * <p>Hard boundary:
 * <ul>
 *   <li>UI must NOT sort/merge/normalize explain or evidence.</li>
 *   <li>UI must NOT depend on explain for normal operation.</li>
 *   <li>Only used behind an explicit debug flag.</li>
 * </ul>
 */
public final class ExplainPanel extends JPanel {

    public ExplainPanel(ExplainBundle bundle) {
        setOpaque(false);
        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        setBorder(new EmptyBorder(6, 0, 0, 0));

        if (bundle == null || bundle.entries == null || bundle.entries.isEmpty()) {
            return;
        }

        for (ExplainEntry e : bundle.entries) {
            if (e == null) {
                continue;
            }
            add(buildEntryBlock(e));
        }
    }

    private static JComponent buildEntryBlock(ExplainEntry e) {
        JPanel block = new JPanel(new BorderLayout());
        block.setOpaque(false);
        block.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createEmptyBorder(4, 0, 4, 0),
                BorderFactory.createMatteBorder(0, 0, 1, 0, UIManager.getColor("Separator.foreground"))
        ));

        String icon = iconFor(e.level);
        String levelText = e.level != null ? e.level.name() : "UNKNOWN";

        JToggleButton header = new JToggleButton();
        header.setOpaque(false);
        header.setFocusPainted(false);
        header.setBorderPainted(false);
        header.setHorizontalAlignment(SwingConstants.LEFT);
        header.setText("▸ " + icon + " " + levelText + "  " + (e.title != null ? e.title : ""));
        header.setFont(header.getFont().deriveFont(Font.BOLD, 12f));

        JPanel body = new JPanel();
        body.setOpaque(false);
        body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
        body.setBorder(new EmptyBorder(4, 18, 6, 0));
        body.setVisible(false);

        List<String> lines = e.lines;
        if (lines != null && !lines.isEmpty()) {
            for (String line : lines) {
                if (line == null || line.isBlank()) {
                    continue;
                }
                JLabel l = new JLabel("▸ " + line);
                l.setOpaque(false);
                l.setFont(l.getFont().deriveFont(Font.PLAIN, 12f));
                body.add(l);
            }
        } else {
            JLabel l = new JLabel("(no details)");
            l.setOpaque(false);
            l.setFont(l.getFont().deriveFont(Font.PLAIN, 12f));
            body.add(l);
        }

        header.addActionListener(ev -> {
            boolean open = header.isSelected();
            header.setText((open ? "▾ " : "▸ ") + icon + " " + levelText + "  " + (e.title != null ? e.title : ""));
            body.setVisible(open);
            block.revalidate();
            block.repaint();
        });

        // Default collapsed.
        header.setSelected(false);

        block.add(header, BorderLayout.NORTH);
        block.add(body, BorderLayout.CENTER);
        return block;
    }

    private static String iconFor(ExplainLevel level) {
        if (level == ExplainLevel.CRITICAL) {
            return "❗";
        }
        if (level == ExplainLevel.WARN) {
            return "⚠";
        }
        return "ℹ";
    }
}
