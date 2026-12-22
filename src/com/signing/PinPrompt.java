package com.signing;

import javax.swing.JPasswordField;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JLabel;
import java.awt.GridLayout;

/** PIN is entered in a local desktop dialog, not in the website. */
public final class PinPrompt {
    private PinPrompt() { }

    public static char[] askForPin() {
        final JPasswordField password = new JPasswordField(18);
        JPanel panel = new JPanel(new GridLayout(0, 1, 4, 4));
        panel.add(new JLabel("Enter your ePass2003 token PIN:"));
        panel.add(password);

        int result = JOptionPane.showConfirmDialog(
                null, panel, "USB Token Authentication",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);

        if (result != JOptionPane.OK_OPTION) {
            return null;
        }
        return password.getPassword();
    }
}
