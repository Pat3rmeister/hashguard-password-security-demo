import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GradientPaint;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridLayout;
import java.awt.GraphicsEnvironment;
import java.awt.RenderingHints;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

/**
 * HashGuard: an educational password-security demonstrator.
 * Never enter a real password into this classroom prototype.
 */
public class PasswordSecurityDemo {
    private static final SecureRandom RANDOM = new SecureRandom();

    private static final Color BACKGROUND = new Color(10, 16, 30);
    private static final Color SURFACE = new Color(20, 30, 49);
    private static final Color BORDER = new Color(56, 73, 104);
    private static final Color TEXT = new Color(235, 242, 255);
    private static final Color MUTED = new Color(155, 171, 198);
    private static final Color CYAN = new Color(57, 211, 255);
    private static final Color GREEN = new Color(52, 211, 153);
    private static final Color YELLOW = new Color(251, 191, 36);
    private static final Color RED = new Color(248, 113, 113);
    private static final Font BODY_FONT = new Font("SansSerif", Font.PLAIN, 14);
    private static final Font SMALL_FONT = new Font("SansSerif", Font.PLAIN, 12);
    private static final Font MONO_FONT = new Font("Monospaced", Font.PLAIN, 13);

    public static void main(String[] args) {
        if (args.length > 0 && "--cli".equalsIgnoreCase(args[0])) {
            runCli();
            return;
        }
        if (GraphicsEnvironment.isHeadless()) {
            System.out.println("HashGuard GUI needs a desktop display. Run this on a computer with Java Swing support.");
            System.out.println("For a launch check in a terminal, use '--cli'.");
            return;
        }
        SwingUtilities.invokeLater(() -> {
            HashGuardFrame frame = new HashGuardFrame();
            frame.setVisible(true);
        });
    }

    private static void runCli() {
        System.out.println("HashGuard now opens as a graphical desktop app.");
        System.out.println("Use 'java src/main/java/PasswordSecurityDemo.java' for the GUI.");
        System.out.println("Use '--cli' only to confirm the Java source launches in terminal mode.");
    }

    private static PasswordReport analyzePassword(String password) {
        int score = 0;
        List<String> feedback = new ArrayList<>();
        if (password.length() >= 12) score += 2;
        else if (password.length() >= 8) score++;
        else feedback.add("Use at least 8 characters; 12 or more is better.");
        if (password.matches(".*[a-z].*")) score++;
        else feedback.add("Add lowercase letters.");
        if (password.matches(".*[A-Z].*")) score++;
        else feedback.add("Add uppercase letters.");
        if (password.matches(".*\\d.*")) score++;
        else feedback.add("Add numbers.");
        if (password.matches(".*[^a-zA-Z0-9].*")) score++;
        else feedback.add("Add a special character.");
        String lowercase = password.toLowerCase();
        if (lowercase.contains("password") || lowercase.contains("qwerty")
                || lowercase.contains("1234")) {
            score = Math.max(0, score - 2);
            feedback.add("Avoid common words and predictable sequences.");
        }
        String rating;
        Color color;
        if (score <= 2) {
            rating = "WEAK";
            color = RED;
        } else if (score <= 4) {
            rating = "MODERATE";
            color = YELLOW;
        } else {
            rating = "STRONG";
            color = GREEN;
        }
        int characterSetSize = characterSetSize(password);
        long searchSpace = searchSpace(password, characterSetSize);
        return new PasswordReport(password.length(), score, rating, color,
                characterSetSize, searchSpace, feedback);
    }

    private static int characterSetSize(String password) {
        int size = 0;
        if (password.matches(".*[a-z].*")) size += 26;
        if (password.matches(".*[A-Z].*")) size += 26;
        if (password.matches(".*\\d.*")) size += 10;
        if (password.matches(".*[^a-zA-Z0-9].*")) size += 32;
        return size == 0 ? 1 : size;
    }

    private static long searchSpace(String password, int characterSetSize) {
        double combinations = Math.pow(characterSetSize, password.length());
        return combinations >= Long.MAX_VALUE ? Long.MAX_VALUE : (long) combinations;
    }

    private static String formatNumber(long number) {
        if (number == Long.MAX_VALUE) return "More than 9 quintillion";
        return String.format("%,d", number);
    }

    private static byte[] hash(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    private static byte[] pbkdf2(String password, byte[] salt, int iterations) {
        try {
            PBEKeySpec keySpec = new PBEKeySpec(password.toCharArray(), salt, iterations, 256);
            try {
                return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                        .generateSecret(keySpec).getEncoded();
            } finally {
                keySpec.clearPassword();
            }
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("PBKDF2 is unavailable", exception);
        }
    }

    private static byte[] randomSalt() {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        return salt;
    }

    private static byte[] concat(byte[] first, byte[] second) {
        byte[] combined = java.util.Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, combined, first.length, second.length);
        return combined;
    }

    private static String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder();
        for (byte value : bytes) result.append(String.format("%02x", value & 0xff));
        return result.toString();
    }

    private static long power(int base, int exponent) {
        long result = 1;
        for (int i = 0; i < exponent; i++) result *= base;
        return result;
    }

    private static long totalCandidates(int maxLength) {
        long total = 0;
        for (int length = 1; length <= maxLength; length++) total += power(26, length);
        return total;
    }

    private static String candidateForAttempt(long attempt) {
        long remaining = attempt;
        int length = 1;
        long lengthCount = 26;
        while (remaining > lengthCount) {
            remaining -= lengthCount;
            length++;
            lengthCount *= 26;
        }
        long value = remaining - 1;
        char[] candidate = new char[length];
        for (int index = length - 1; index >= 0; index--) {
            candidate[index] = (char) ('a' + value % 26);
            value /= 26;
        }
        return new String(candidate);
    }

    private static JPanel card() {
        JPanel panel = new JPanel(new BorderLayout(12, 12));
        panel.setBackground(SURFACE);
        panel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER),
                BorderFactory.createEmptyBorder(16, 16, 16, 16)));
        return panel;
    }

    private static JPanel titledCard(String title, String subtitle) {
        JPanel panel = card();
        JPanel header = new JPanel();
        header.setOpaque(false);
        header.setLayout(new BoxLayout(header, BoxLayout.Y_AXIS));
        JLabel titleLabel = new JLabel(title);
        titleLabel.setForeground(TEXT);
        titleLabel.setFont(new Font("SansSerif", Font.BOLD, 16));
        JLabel subtitleLabel = new JLabel(subtitle);
        subtitleLabel.setForeground(MUTED);
        subtitleLabel.setFont(SMALL_FONT);
        header.add(titleLabel);
        header.add(Box.createVerticalStrut(4));
        header.add(subtitleLabel);
        panel.add(header, BorderLayout.NORTH);
        return panel;
    }

    private static JLabel bodyLabel(String text) {
        JLabel label = new JLabel(text);
        label.setForeground(TEXT);
        label.setFont(BODY_FONT);
        return label;
    }

    private static JLabel mutedLabel(String text) {
        JLabel label = new JLabel(text);
        label.setForeground(MUTED);
        label.setFont(SMALL_FONT);
        return label;
    }

    private static JTextArea outputArea() {
        JTextArea area = new JTextArea();
        area.setEditable(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setBackground(new Color(12, 19, 34));
        area.setForeground(TEXT);
        area.setCaretColor(TEXT);
        area.setFont(MONO_FONT);
        area.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        return area;
    }

    private static void styleTextField(JTextField field) {
        field.setBackground(new Color(12, 19, 34));
        field.setForeground(TEXT);
        field.setCaretColor(CYAN);
        field.setFont(BODY_FONT);
        field.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER),
                BorderFactory.createEmptyBorder(8, 10, 8, 10)));
    }

    private static JButton actionButton(String text, Color color) {
        JButton button = new JButton(text);
        button.setForeground(new Color(6, 15, 27));
        button.setBackground(color);
        button.setFont(new Font("SansSerif", Font.BOLD, 13));
        button.setFocusPainted(false);
        button.setBorder(BorderFactory.createEmptyBorder(10, 16, 10, 16));
        button.setOpaque(true);
        return button;
    }

    private static void styleCheckBox(JCheckBox checkBox) {
        checkBox.setForeground(MUTED);
        checkBox.setBackground(SURFACE);
        checkBox.setFont(SMALL_FONT);
        checkBox.setFocusPainted(false);
    }

    private static void addDocumentListener(JTextField field, Runnable action) {
        field.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent event) { action.run(); }
            public void removeUpdate(DocumentEvent event) { action.run(); }
            public void changedUpdate(DocumentEvent event) { action.run(); }
        });
    }

    private static String passwordText(JPasswordField field) {
        return new String(field.getPassword());
    }

    private static class HashGuardFrame extends JFrame {
        private final JTabbedPane tabs = new JTabbedPane();
        private JPasswordField strengthInput;
        private JLabel strengthRating;
        private JLabel strengthScore;
        private JLabel strengthSearch;
        private JLabel strengthFeedback;
        private StrengthMeter strengthMeter;
        private SearchSpaceChart searchSpaceChart;
        private JPasswordField hashInput;
        private JTextArea hashOutput;
        private JTextArea saltOutput;
        private HashGraphic hashGraphic;
        private JPasswordField speedInput;
        private JLabel speedStatus;
        private JLabel shaTimeLabel;
        private JLabel pbkdfTimeLabel;
        private JLabel slowdownLabel;
        private ComparisonChart comparisonChart;
        private JButton speedButton;
        private JTextField bruteInput;
        private JLabel bruteStatus;
        private JLabel bruteCandidate;
        private JLabel bruteAttempts;
        private JLabel bruteElapsed;
        private JProgressBar bruteProgress;
        private BruteForceGraphic bruteGraphic;
        private JButton bruteStart;
        private JButton bruteStop;
        private SwingWorker<BruteResult, BruteProgress> bruteWorker;
        private long bruteStartNanos;

        HashGuardFrame() {
            super("HashGuard | Password Security Lab");
            setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
            setMinimumSize(new Dimension(980, 680));
            setSize(1160, 780);
            setLocationRelativeTo(null);
            getContentPane().setBackground(BACKGROUND);
            setLayout(new BorderLayout());
            add(buildHeader(), BorderLayout.NORTH);
            styleTabs();
            tabs.addTab("Strength Lab", buildStrengthTab());
            tabs.addTab("Hash + Salt", buildHashTab());
            tabs.addTab("Speed Lab", buildSpeedTab());
            tabs.addTab("Brute-Force Visualizer", buildBruteForceTab());
            add(tabs, BorderLayout.CENTER);
            add(buildFooter(), BorderLayout.SOUTH);
        }

        private JPanel buildHeader() {
            JPanel header = new JPanel(new BorderLayout());
            header.setBackground(BACKGROUND);
            header.setBorder(BorderFactory.createEmptyBorder(22, 26, 14, 26));
            JPanel titleBlock = new JPanel();
            titleBlock.setOpaque(false);
            titleBlock.setLayout(new BoxLayout(titleBlock, BoxLayout.Y_AXIS));
            JLabel title = new JLabel("HASHGUARD");
            title.setForeground(CYAN);
            title.setFont(new Font("SansSerif", Font.BOLD, 30));
            JLabel subtitle = new JLabel("Password security, made visible");
            subtitle.setForeground(TEXT);
            subtitle.setFont(new Font("SansSerif", Font.PLAIN, 15));
            titleBlock.add(title);
            titleBlock.add(Box.createVerticalStrut(3));
            titleBlock.add(subtitle);
            JLabel badge = new JLabel("  LOCAL CLASSROOM DEMO  ");
            badge.setForeground(GREEN);
            badge.setFont(new Font("Monospaced", Font.BOLD, 12));
            badge.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(new Color(34, 120, 98)),
                    BorderFactory.createEmptyBorder(8, 8, 8, 8)));
            header.add(titleBlock, BorderLayout.WEST);
            header.add(badge, BorderLayout.EAST);
            return header;
        }

        private void styleTabs() {
            tabs.setBackground(BACKGROUND);
            tabs.setForeground(TEXT);
            tabs.setFont(new Font("SansSerif", Font.BOLD, 13));
            tabs.setBorder(BorderFactory.createEmptyBorder(0, 18, 0, 18));
        }

        private JPanel buildFooter() {
            JPanel footer = new JPanel(new BorderLayout());
            footer.setBackground(BACKGROUND);
            footer.setBorder(BorderFactory.createEmptyBorder(8, 26, 14, 26));
            footer.add(mutedLabel("Educational prototype • Never enter a real password"), BorderLayout.WEST);
            footer.add(mutedLabel("Java Swing • SHA-256 • PBKDF2"), BorderLayout.EAST);
            return footer;
        }

        private JPanel buildStrengthTab() {
            JPanel root = new JPanel(new BorderLayout(16, 16));
            root.setBackground(BACKGROUND);
            root.setBorder(BorderFactory.createEmptyBorder(18, 8, 10, 8));
            JPanel inputCard = titledCard("PASSWORD CHECKER", "Type a sample password and see the analysis update live.");
            JPanel inputRow = new JPanel(new BorderLayout(10, 0));
            inputRow.setOpaque(false);
            strengthInput = new JPasswordField("Orbit7!Sky");
            styleTextField(strengthInput);
            JCheckBox show = new JCheckBox("Show sample");
            styleCheckBox(show);
            show.addActionListener(event -> strengthInput.setEchoChar(show.isSelected() ? (char) 0 : '•'));
            inputRow.add(strengthInput, BorderLayout.CENTER);
            inputRow.add(show, BorderLayout.EAST);
            inputCard.add(inputRow, BorderLayout.CENTER);
            root.add(inputCard, BorderLayout.NORTH);
            JPanel content = new JPanel(new GridLayout(1, 2, 16, 0));
            content.setOpaque(false);
            JPanel scoreCard = titledCard("STRENGTH SIGNAL", "A quick visual estimate based on common password characteristics.");
            JPanel scoreBody = new JPanel();
            scoreBody.setOpaque(false);
            scoreBody.setLayout(new BoxLayout(scoreBody, BoxLayout.Y_AXIS));
            strengthRating = bodyLabel("MODERATE");
            strengthRating.setFont(new Font("SansSerif", Font.BOLD, 30));
            strengthRating.setForeground(YELLOW);
            strengthRating.setAlignmentX(LEFT_ALIGNMENT);
            strengthScore = mutedLabel("Score 0 / 6");
            strengthScore.setAlignmentX(LEFT_ALIGNMENT);
            strengthMeter = new StrengthMeter();
            strengthMeter.setAlignmentX(LEFT_ALIGNMENT);
            strengthMeter.setMaximumSize(new Dimension(Integer.MAX_VALUE, 80));
            strengthSearch = bodyLabel("Search space: calculating...");
            strengthSearch.setAlignmentX(LEFT_ALIGNMENT);
            scoreBody.add(Box.createVerticalStrut(8));
            scoreBody.add(strengthRating);
            scoreBody.add(Box.createVerticalStrut(2));
            scoreBody.add(strengthScore);
            scoreBody.add(Box.createVerticalStrut(16));
            scoreBody.add(strengthMeter);
            scoreBody.add(Box.createVerticalStrut(14));
            scoreBody.add(strengthSearch);
            scoreBody.add(Box.createVerticalStrut(10));
            searchSpaceChart = new SearchSpaceChart();
            searchSpaceChart.setPreferredSize(new Dimension(300, 145));
            scoreBody.add(searchSpaceChart);
            scoreCard.add(scoreBody, BorderLayout.CENTER);
            JPanel feedbackCard = titledCard("WHAT TO IMPROVE", "The app explains the score instead of just assigning a label.");
            JPanel feedbackBody = new JPanel(new BorderLayout(0, 12));
            feedbackBody.setOpaque(false);
            strengthFeedback = bodyLabel("Enter a sample password to begin.");
            strengthFeedback.setVerticalAlignment(SwingConstants.TOP);
            feedbackBody.add(strengthFeedback, BorderLayout.NORTH);
            JTextArea tips = outputArea();
            tips.setFont(BODY_FONT);
            tips.setText("GOOD PASSWORD HABITS\\n\\n"
                    + "• Prefer a long passphrase over a short complicated word.\\n"
                    + "• Avoid names, dates, repeated characters, and common patterns.\\n"
                    + "• Never reuse an important password.\\n\\n"
                    + "This checker is an educational estimate, not a security guarantee.");
            feedbackBody.add(new JScrollPane(tips), BorderLayout.CENTER);
            feedbackCard.add(feedbackBody, BorderLayout.CENTER);
            content.add(scoreCard);
            content.add(feedbackCard);
            root.add(content, BorderLayout.CENTER);
            addDocumentListener(strengthInput, this::updateStrength);
            updateStrength();
            return root;
        }

        private JPanel buildHashTab() {
            JPanel root = new JPanel(new BorderLayout(16, 16));
            root.setBackground(BACKGROUND);
            root.setBorder(BorderFactory.createEmptyBorder(18, 8, 10, 8));
            JPanel inputCard = titledCard("HASH TRANSFORMATION", "See how one small input change creates a completely different digest.");
            JPanel inputRow = new JPanel(new BorderLayout(10, 0));
            inputRow.setOpaque(false);
            hashInput = new JPasswordField("Orbit7!Sky");
            styleTextField(hashInput);
            JButton hashButton = actionButton("Generate SHA-256", CYAN);
            hashButton.addActionListener(event -> updateHash());
            inputRow.add(hashInput, BorderLayout.CENTER);
            inputRow.add(hashButton, BorderLayout.EAST);
            inputCard.add(inputRow, BorderLayout.CENTER);
            root.add(inputCard, BorderLayout.NORTH);
            JPanel hashCard = titledCard("AVALANCHE EFFECT", "The digest has a fixed length even when the input changes.");
            JPanel hashContent = new JPanel(new GridLayout(1, 2, 14, 0));
            hashContent.setOpaque(false);
            hashOutput = outputArea();
            hashGraphic = new HashGraphic();
            hashContent.add(new JScrollPane(hashOutput));
            hashContent.add(hashGraphic);
            hashCard.add(hashContent, BorderLayout.CENTER);
            JPanel saltCard = titledCard("SALTED STORAGE", "A random salt makes the same password produce different stored values.");
            JPanel saltContent = new JPanel(new BorderLayout(10, 0));
            saltContent.setOpaque(false);
            saltOutput = outputArea();
            JButton saltButton = actionButton("Generate two salts", GREEN);
            saltButton.addActionListener(event -> updateSalt());
            saltContent.add(new JScrollPane(saltOutput), BorderLayout.CENTER);
            saltContent.add(saltButton, BorderLayout.SOUTH);
            saltCard.add(saltContent, BorderLayout.CENTER);
            JPanel lower = new JPanel(new GridLayout(1, 2, 16, 0));
            lower.setOpaque(false);
            lower.add(hashCard);
            lower.add(saltCard);
            root.add(lower, BorderLayout.CENTER);
            updateHash();
            updateSalt();
            return root;
        }

        private JPanel buildSpeedTab() {
            JPanel root = new JPanel(new BorderLayout(16, 16));
            root.setBackground(BACKGROUND);
            root.setBorder(BorderFactory.createEmptyBorder(18, 8, 10, 8));
            JPanel inputCard = titledCard("HASHING SPEED LAB", "Fast hashes are useful for integrity checks; password storage needs deliberate work.");
            JPanel inputRow = new JPanel(new BorderLayout(10, 0));
            inputRow.setOpaque(false);
            speedInput = new JPasswordField("Orbit7!Sky");
            styleTextField(speedInput);
            speedButton = actionButton("Run comparison", YELLOW);
            speedButton.addActionListener(event -> runSpeedComparison());
            inputRow.add(speedInput, BorderLayout.CENTER);
            inputRow.add(speedButton, BorderLayout.EAST);
            inputCard.add(inputRow, BorderLayout.CENTER);
            root.add(inputCard, BorderLayout.NORTH);
            JPanel statsCard = titledCard("MEASURED ON THIS MACHINE", "The exact numbers will change with hardware and system load.");
            JPanel stats = new JPanel(new GridLayout(3, 2, 10, 10));
            stats.setOpaque(false);
            stats.add(mutedLabel("SHA-256 average"));
            shaTimeLabel = bodyLabel("—");
            stats.add(shaTimeLabel);
            stats.add(mutedLabel("PBKDF2 average"));
            pbkdfTimeLabel = bodyLabel("—");
            stats.add(pbkdfTimeLabel);
            stats.add(mutedLabel("Slowdown"));
            slowdownLabel = bodyLabel("—");
            slowdownLabel.setForeground(YELLOW);
            stats.add(slowdownLabel);
            statsCard.add(stats, BorderLayout.CENTER);
            JPanel chartCard = titledCard("WHY SLOW HASHING MATTERS", "A longer bar means each password guess costs more work.");
            comparisonChart = new ComparisonChart();
            chartCard.add(comparisonChart, BorderLayout.CENTER);
            JPanel lower = new JPanel(new GridLayout(1, 2, 16, 0));
            lower.setOpaque(false);
            lower.add(statsCard);
            lower.add(chartCard);
            root.add(lower, BorderLayout.CENTER);
            speedStatus = mutedLabel("Ready to run a local timing comparison.");
            root.add(speedStatus, BorderLayout.SOUTH);
            return root;
        }

        private JPanel buildBruteForceTab() {
            JPanel root = new JPanel(new BorderLayout(16, 16));
            root.setBackground(BACKGROUND);
            root.setBorder(BorderFactory.createEmptyBorder(18, 8, 10, 8));
            JPanel inputCard = titledCard("SAFE BRUTE-FORCE VISUALIZER", "A bounded toy search for classroom visualization—not an attack tool.");
            JPanel inputRow = new JPanel(new BorderLayout(10, 0));
            inputRow.setOpaque(false);
            bruteInput = new JTextField("test");
            styleTextField(bruteInput);
            bruteStart = actionButton("Start search", RED);
            bruteStop = actionButton("Stop", new Color(125, 143, 173));
            bruteStop.setEnabled(false);
            bruteStart.addActionListener(event -> startBruteForce());
            bruteStop.addActionListener(event -> stopBruteForce());
            JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
            buttons.setOpaque(false);
            buttons.add(bruteStart);
            buttons.add(bruteStop);
            inputRow.add(bruteInput, BorderLayout.CENTER);
            inputRow.add(buttons, BorderLayout.EAST);
            inputCard.add(inputRow, BorderLayout.CENTER);
            root.add(inputCard, BorderLayout.NORTH);
            JPanel visualCard = titledCard("SEARCH TELEMETRY", "Only lowercase targets from 1–4 characters are accepted.");
            bruteGraphic = new BruteForceGraphic();
            visualCard.add(bruteGraphic, BorderLayout.CENTER);
            JPanel metricsCard = titledCard("LIVE METRICS", "The visualization stays local and does not touch accounts, websites, or files.");
            JPanel metrics = new JPanel();
            metrics.setOpaque(false);
            metrics.setLayout(new BoxLayout(metrics, BoxLayout.Y_AXIS));
            bruteStatus = bodyLabel("Ready. Try a short sample such as 'test'.");
            bruteCandidate = bodyLabel("Current candidate: —");
            bruteAttempts = bodyLabel("Attempts: 0");
            bruteElapsed = bodyLabel("Elapsed: 0 ms");
            for (JLabel label : new JLabel[]{bruteStatus, bruteCandidate, bruteAttempts, bruteElapsed}) {
                label.setAlignmentX(LEFT_ALIGNMENT);
                metrics.add(label);
                metrics.add(Box.createVerticalStrut(12));
            }
            bruteProgress = new JProgressBar();
            bruteProgress.setStringPainted(true);
            bruteProgress.setForeground(RED);
            bruteProgress.setBackground(new Color(12, 19, 34));
            bruteProgress.setBorder(BorderFactory.createLineBorder(BORDER));
            bruteProgress.setAlignmentX(LEFT_ALIGNMENT);
            metrics.add(bruteProgress);
            metricsCard.add(metrics, BorderLayout.CENTER);
            JPanel lower = new JPanel(new GridLayout(1, 2, 16, 0));
            lower.setOpaque(false);
            lower.add(visualCard);
            lower.add(metricsCard);
            root.add(lower, BorderLayout.CENTER);
            return root;
        }

        private void updateStrength() {
            PasswordReport report = analyzePassword(passwordText(strengthInput));
            strengthRating.setText(report.rating());
            strengthRating.setForeground(report.color());
            strengthScore.setText("Score " + report.score() + " / 6  •  " + report.length() + " characters");
            strengthSearch.setText("Search space: " + formatNumber(report.searchSpace()) + " possible combinations");
            strengthFeedback.setText(report.feedback().isEmpty()
                    ? "This sample uses a strong mix of length and character types."
                    : "Suggestions: " + String.join("  •  ", report.feedback()));
            strengthMeter.setScore(report.score());
            searchSpaceChart.setReport(report);
        }

        private void updateHash() {
            String password = passwordText(hashInput);
            byte[] original = password.getBytes(StandardCharsets.UTF_8);
            byte[] changed = (password + "!").getBytes(StandardCharsets.UTF_8);
            String originalHash = hex(hash(original));
            String changedHash = hex(hash(changed));
            int differences = 0;
            for (int index = 0; index < originalHash.length(); index++) {
                if (originalHash.charAt(index) != changedHash.charAt(index)) differences++;
            }
            hashOutput.setText("INPUT A\n"
                    + "UTF-8 bytes: " + hex(original) + "\n"
                    + "SHA-256:     " + originalHash + "\n\n"
                    + "INPUT B = A + !\n"
                    + "SHA-256:     " + changedHash + "\n\n"
                    + "Changed hex positions: " + differences + " / " + originalHash.length()
                    + "\n\nThe avalanche effect means a tiny input change produces a very different digest.");
            hashGraphic.setHashes(originalHash, changedHash);
        }

        private void updateSalt() {
            String password = passwordText(hashInput);
            byte[] saltA = randomSalt();
            byte[] saltB = randomSalt();
            saltOutput.setText("PASSWORD: same sample input\n\n"
                    + "SALT A:   " + hex(saltA) + "\n"
                    + "HASH A:   " + hex(pbkdf2(password, saltA, 120_000)) + "\n\n"
                    + "SALT B:   " + hex(saltB) + "\n"
                    + "HASH B:   " + hex(pbkdf2(password, saltB, 120_000)) + "\n\n"
                    + "Same password + different random salt = different stored result.");
        }

        private void runSpeedComparison() {
            speedButton.setEnabled(false);
            speedStatus.setText("Running local benchmark…");
            shaTimeLabel.setText("measuring…");
            pbkdfTimeLabel.setText("measuring…");
            slowdownLabel.setText("measuring…");
            comparisonChart.setValues(0, 0);
            String password = passwordText(speedInput);
            SwingWorker<SpeedResult, Void> worker = new SwingWorker<>() {
                protected SpeedResult doInBackground() {
                    byte[] bytes = password.getBytes(StandardCharsets.UTF_8);
                    byte[] salt = randomSalt();
                    int shaAttempts = 10_000;
                    int pbkdfAttempts = 3;
                    int iterations = 120_000;
                    hash(bytes);
                    pbkdf2(password, salt, iterations);
                    long shaStart = System.nanoTime();
                    for (int index = 0; index < shaAttempts; index++) hash(bytes);
                    long shaNanos = System.nanoTime() - shaStart;
                    long pbkdfStart = System.nanoTime();
                    for (int index = 0; index < pbkdfAttempts; index++) pbkdf2(password, salt, iterations);
                    long pbkdfNanos = System.nanoTime() - pbkdfStart;
                    return new SpeedResult(
                            shaNanos / 1_000_000.0 / shaAttempts,
                            pbkdfNanos / 1_000_000.0 / pbkdfAttempts,
                            iterations);
                }

                protected void done() {
                    try {
                        SpeedResult result = get();
                        double multiplier = result.pbkdfMillis() / Math.max(result.shaMillis(), 0.0001);
                        shaTimeLabel.setText(String.format("%.4f ms", result.shaMillis()));
                        pbkdfTimeLabel.setText(String.format("%.2f ms", result.pbkdfMillis()));
                        slowdownLabel.setText(String.format("%.0fx slower", multiplier));
                        comparisonChart.setValues(result.shaMillis(), result.pbkdfMillis());
                        speedStatus.setText("Done. PBKDF2 used " + result.iterations() + " iterations in this demo.");
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                        speedStatus.setText("Benchmark interrupted.");
                    } catch (ExecutionException exception) {
                        speedStatus.setText("Benchmark failed: " + exception.getCause().getMessage());
                    } finally {
                        speedButton.setEnabled(true);
                    }
                }
            };
            worker.execute();
        }

        private void startBruteForce() {
            String target = bruteInput.getText().trim();
            if (!target.matches("[a-z]{1,4}")) {
                bruteStatus.setForeground(RED);
                bruteStatus.setText("Use only 1–4 lowercase letters.");
                return;
            }
            long total = totalCandidates(target.length());
            bruteStart.setEnabled(false);
            bruteStop.setEnabled(true);
            bruteInput.setEnabled(false);
            bruteProgress.setMaximum((int) total);
            bruteProgress.setValue(0);
            bruteProgress.setString("0 / " + formatNumber(total));
            bruteStatus.setForeground(CYAN);
            bruteStatus.setText("Searching the toy candidate space…");
            bruteCandidate.setText("Current candidate: —");
            bruteAttempts.setText("Attempts: 0");
            bruteElapsed.setText("Elapsed: 0 ms");
            bruteGraphic.reset(total);
            bruteStartNanos = System.nanoTime();
            bruteWorker = new SwingWorker<>() {
                protected BruteResult doInBackground() {
                    for (long attempt = 1; attempt <= total; attempt++) {
                        if (isCancelled()) return new BruteResult(false, attempt - 1, "");
                        String candidate = candidateForAttempt(attempt);
                        if (attempt == 1 || attempt % 250 == 0 || candidate.equals(target)) {
                            publish(new BruteProgress(attempt, candidate));
                        }
                        if (candidate.equals(target)) return new BruteResult(true, attempt, candidate);
                        if (attempt % 250 == 0) {
                            try {
                                Thread.sleep(2);
                            } catch (InterruptedException exception) {
                                Thread.currentThread().interrupt();
                                return new BruteResult(false, attempt, candidate);
                            }
                        }
                    }
                    return new BruteResult(false, total, "");
                }

                protected void process(List<BruteProgress> updates) {
                    if (updates.isEmpty()) return;
                    BruteProgress update = updates.get(updates.size() - 1);
                    updateBruteProgress(update, total);
                }

                protected void done() {
                    try {
                        BruteResult result = get();
                        updateBruteProgress(new BruteProgress(result.attempts(), result.candidate()), total);
                        if (result.found()) {
                            bruteStatus.setForeground(GREEN);
                            bruteStatus.setText("Target found safely inside the toy search space.");
                            bruteGraphic.setFound(true);
                        } else if (isCancelled()) {
                            bruteStatus.setForeground(YELLOW);
                            bruteStatus.setText("Search stopped by the user.");
                        } else {
                            bruteStatus.setForeground(YELLOW);
                            bruteStatus.setText("Search completed without a match.");
                        }
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                        bruteStatus.setText("Search interrupted.");
                    } catch (ExecutionException exception) {
                        bruteStatus.setText("Search failed: " + exception.getCause().getMessage());
                    } finally {
                        bruteStart.setEnabled(true);
                        bruteStop.setEnabled(false);
                        bruteInput.setEnabled(true);
                    }
                }
            };
            bruteWorker.execute();
        }

        private void updateBruteProgress(BruteProgress update, long total) {
            long elapsed = System.nanoTime() - bruteStartNanos;
            bruteProgress.setValue((int) Math.min(update.attempts(), total));
            bruteProgress.setString(formatNumber(update.attempts()) + " / " + formatNumber(total));
            bruteCandidate.setText("Current candidate: " + (update.candidate().isEmpty() ? "—" : update.candidate()));
            bruteAttempts.setText("Attempts: " + formatNumber(update.attempts()));
            bruteElapsed.setText(String.format("Elapsed: %.0f ms", elapsed / 1_000_000.0));
            bruteGraphic.setProgress(update.attempts(), update.candidate());
        }

        private void stopBruteForce() {
            if (bruteWorker != null) bruteWorker.cancel(true);
        }
    }

    private static class StrengthMeter extends JPanel {
        private int score;

        StrengthMeter() {
            setOpaque(false);
            setPreferredSize(new Dimension(400, 72));
        }

        void setScore(int score) {
            this.score = Math.max(0, Math.min(6, score));
            repaint();
        }

        protected void paintComponent(Graphics graphics) {
            super.paintComponent(graphics);
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int gap = 7;
            int left = 2;
            int top = 12;
            int width = Math.max(20, (getWidth() - gap * 5 - 4) / 6);
            for (int index = 0; index < 6; index++) {
                Color color = index < score ? meterColor(index) : new Color(49, 63, 88);
                g.setColor(color);
                g.fillRoundRect(left + index * (width + gap), top, width, 18, 8, 8);
            }
            g.setColor(MUTED);
            g.setFont(SMALL_FONT);
            g.drawString("weak", 2, 54);
            g.drawString("strong", Math.max(2, getWidth() - 42), 54);
            g.dispose();
        }

        private Color meterColor(int index) {
            if (index <= 1) return RED;
            if (index <= 3) return YELLOW;
            return GREEN;
        }
    }

    private static class SearchSpaceChart extends JPanel {
        private PasswordReport report;

        SearchSpaceChart() { setOpaque(false); }

        void setReport(PasswordReport report) {
            this.report = report;
            repaint();
        }

        protected void paintComponent(Graphics graphics) {
            super.paintComponent(graphics);
            if (report == null) return;
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setColor(new Color(12, 19, 34));
            g.fillRoundRect(0, 0, getWidth(), getHeight(), 12, 12);
            g.setColor(MUTED);
            g.setFont(SMALL_FONT);
            g.drawString("SEARCH-SPACE GROWTH", 12, 22);
            g.drawString("possible combinations", 12, getHeight() - 12);
            int maxBars = Math.min(12, Math.max(5, report.length() + 2));
            int chartLeft = 15;
            int chartBottom = getHeight() - 30;
            int chartHeight = getHeight() - 62;
            int barWidth = Math.max(8, (getWidth() - 35) / maxBars - 4);
            double maxLog = Math.max(1.0, maxBars * Math.log10(report.characterSetSize()));
            for (int index = 1; index <= maxBars; index++) {
                double logValue = index * Math.log10(report.characterSetSize());
                int barHeight = (int) Math.max(3, chartHeight * logValue / maxLog);
                int x = chartLeft + (index - 1) * (barWidth + 4);
                int y = chartBottom - barHeight;
                g.setPaint(new GradientPaint(x, y, CYAN, x, chartBottom, new Color(43, 95, 153)));
                g.fillRoundRect(x, y, barWidth, barHeight, 6, 6);
                g.setColor(MUTED);
                g.setFont(new Font("SansSerif", Font.PLAIN, 9));
                g.drawString(String.valueOf(index), x + barWidth / 2 - 2, chartBottom + 13);
            }
            g.dispose();
        }
    }

    private static class HashGraphic extends JPanel {
        private String first = "";
        private String second = "";

        HashGraphic() {
            setOpaque(false);
            setPreferredSize(new Dimension(300, 220));
        }

        void setHashes(String first, String second) {
            this.first = first;
            this.second = second;
            repaint();
        }

        protected void paintComponent(Graphics graphics) {
            super.paintComponent(graphics);
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setColor(new Color(12, 19, 34));
            g.fillRoundRect(0, 0, getWidth(), getHeight(), 12, 12);
            g.setFont(SMALL_FONT);
            g.setColor(MUTED);
            g.drawString("HEX DIGEST MAP", 14, 22);
            drawStrip(g, first, 14, 54, CYAN);
            drawStrip(g, second, 14, 112, YELLOW);
            g.setColor(TEXT);
            g.drawString("A", 14, 44);
            g.drawString("A + !", 14, 102);
            g.setColor(MUTED);
            g.drawString("Each square is one hex character", 14, getHeight() - 15);
            g.dispose();
        }

        private void drawStrip(Graphics2D g, String value, int x, int y, Color base) {
            if (value.isEmpty()) return;
            int size = Math.max(4, Math.min(11, (getWidth() - 30) / value.length() - 1));
            for (int index = 0; index < value.length(); index++) {
                boolean changed = !first.isEmpty() && !second.isEmpty()
                        && first.charAt(index) != second.charAt(index);
                g.setColor(changed ? RED : base);
                int squareX = x + index * (size + 1);
                g.fillRoundRect(squareX, y, size, 22, 4, 4);
            }
        }
    }

    private static class ComparisonChart extends JPanel {
        private double shaMillis;
        private double pbkdfMillis;

        ComparisonChart() {
            setOpaque(false);
            setPreferredSize(new Dimension(350, 180));
        }

        void setValues(double shaMillis, double pbkdfMillis) {
            this.shaMillis = shaMillis;
            this.pbkdfMillis = pbkdfMillis;
            repaint();
        }

        protected void paintComponent(Graphics graphics) {
            super.paintComponent(graphics);
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setColor(new Color(12, 19, 34));
            g.fillRoundRect(0, 0, getWidth(), getHeight(), 12, 12);
            g.setColor(MUTED);
            g.setFont(SMALL_FONT);
            g.drawString("AVERAGE TIME PER ATTEMPT", 14, 23);
            double max = Math.max(1.0, Math.max(shaMillis, pbkdfMillis));
            drawBar(g, "SHA-256", shaMillis, max, 55, CYAN);
            drawBar(g, "PBKDF2", pbkdfMillis, max, 112, YELLOW);
            g.dispose();
        }

        private void drawBar(Graphics2D g, String name, double value, double max, int y, Color color) {
            int left = 75;
            int width = Math.max(5, (int) ((getWidth() - left - 30) * value / max));
            g.setColor(MUTED);
            g.setFont(SMALL_FONT);
            g.drawString(name, 14, y + 15);
            g.setPaint(new GradientPaint(left, y, color, left + width, y, color.darker()));
            g.fillRoundRect(left, y, width, 22, 8, 8);
            g.setColor(TEXT);
            g.drawString(value == 0 ? "—" : String.format("%.3f ms", value), left + width + 8, y + 15);
        }
    }

    private static class BruteForceGraphic extends JPanel {
        private long total;
        private long attempts;
        private String candidate = "";
        private boolean found;

        BruteForceGraphic() {
            setOpaque(false);
            setPreferredSize(new Dimension(460, 300));
        }

        void reset(long total) {
            this.total = total;
            this.attempts = 0;
            this.candidate = "";
            this.found = false;
            repaint();
        }

        void setProgress(long attempts, String candidate) {
            this.attempts = attempts;
            this.candidate = candidate;
            repaint();
        }

        void setFound(boolean found) {
            this.found = found;
            repaint();
        }

        protected void paintComponent(Graphics graphics) {
            super.paintComponent(graphics);
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setColor(new Color(12, 19, 34));
            g.fillRoundRect(0, 0, getWidth(), getHeight(), 14, 14);
            int centerX = getWidth() / 2;
            int centerY = Math.min(145, getHeight() / 2);
            int radius = Math.min(88, Math.max(52, getWidth() / 5));
            g.setStroke(new BasicStroke(12, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            g.setColor(new Color(45, 59, 84));
            g.drawArc(centerX - radius, centerY - radius, radius * 2, radius * 2, 220, 280);
            double fraction = total == 0 ? 0 : Math.min(1.0, attempts / (double) total);
            g.setColor(found ? GREEN : RED);
            g.drawArc(centerX - radius, centerY - radius, radius * 2, radius * 2,
                    220, (int) (-280 * fraction));
            g.setColor(TEXT);
            g.setFont(new Font("Monospaced", Font.BOLD, 28));
            String shown = candidate.isEmpty() ? "—" : candidate;
            int textWidth = g.getFontMetrics().stringWidth(shown);
            g.drawString(shown, centerX - textWidth / 2, centerY + 10);
            g.setFont(SMALL_FONT);
            g.setColor(MUTED);
            String label = found ? "FOUND" : "CURRENT CANDIDATE";
            int labelWidth = g.getFontMetrics().stringWidth(label);
            g.drawString(label, centerX - labelWidth / 2, centerY + 33);
            g.setColor(MUTED);
            g.drawString("enumerating lowercase candidates", 15, getHeight() - 24);
            g.drawString(total == 0 ? "0 total" : formatNumber(total) + " total candidates", 15, getHeight() - 9);
            g.dispose();
        }
    }

    private record PasswordReport(int length, int score, String rating, Color color,
                                  int characterSetSize, long searchSpace, List<String> feedback) {}

    private record SpeedResult(double shaMillis, double pbkdfMillis, int iterations) {}

    private record BruteProgress(long attempts, String candidate) {}

    private record BruteResult(boolean found, long attempts, String candidate) {}
}
