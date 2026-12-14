import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GraphicsEnvironment;
import java.awt.GradientPaint;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridLayout;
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
import javax.swing.JMenu;
import javax.swing.JMenuBar;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JOptionPane;
import javax.swing.KeyStroke;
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
    private static final int PBKDF2_ITERATIONS = 120_000;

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
    private static final String[] LAB_NAMES = {
            "Guided Demo",
            "Strength Lab",
            "Hash + Salt",
            "Speed Lab",
            "Brute-Force Visualizer",
            "Verification",
            "Byte Inspector"
    };

    public static void main(String[] args) {
        if (args.length > 0 && "--cli".equalsIgnoreCase(args[0])) {
            runCli();
            return;
        }
        if (args.length > 0 && "--self-test".equalsIgnoreCase(args[0])) {
            runSelfTest();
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

    private static void runSelfTest() {
        PasswordReport weak = analyzePassword("password123");
        PasswordReport strong = analyzePassword("Orbit7!Sky");
        int passed = 0;
        passed += check("common sample rates WEAK", "WEAK".equals(weak.rating()));
        passed += check("mixed sample rates STRONG", "STRONG".equals(strong.rating()));
        passed += check("weak score is lower than strong score", weak.score() < strong.score());
        passed += check("common-pattern feedback", weak.feedback().stream()
                .anyMatch(message -> message.contains("common")));
        passed += check("repeated-character warning", analyzePassword("aaabB7!").feedback().stream()
                .anyMatch(message -> message.contains("same character")));
        passed += check("sequence warning", analyzePassword("abcX7!yz").feedback().stream()
                .anyMatch(message -> message.contains("runs")));
        passed += check("repeated-block warning", analyzePassword("echoechoX7!").feedback().stream()
                .anyMatch(message -> message.contains("block")));
        passed += check("empty input has zero estimated entropy", analyzePassword("").entropyBits() == 0.0);
        passed += check("mixed sample entropy estimate exceeds 30 bits", strong.entropyBits() > 30);
        passed += check("single lowercase character has 26 combinations", analyzePassword("a").searchSpace() == 26);
        byte[] sample = "Orbit7!Sky".getBytes(StandardCharsets.UTF_8);
        passed += check("SHA-256 produces 32 bytes", hash(sample).length == 32);
        passed += check("SHA-256 repeats for identical bytes", MessageDigest.isEqual(hash(sample), hash(sample)));
        passed += check("appending ! changes SHA-256 output", !MessageDigest.isEqual(
                hash(sample), hash("Orbit7!Sky!".getBytes(StandardCharsets.UTF_8))));
        passed += check("first brute-force candidate is a", "a".equals(candidateForAttempt(1)));
        passed += check("last one-character candidate is z", "z".equals(candidateForAttempt(26)));
        passed += check("first two-character candidate is aa", "aa".equals(candidateForAttempt(27)));
        passed += check("cat occurs on attempt 2074", "cat".equals(candidateForAttempt(2074)));
        passed += check("last four-character candidate is zzzz",
                "zzzz".equals(candidateForAttempt(totalCandidates(4))));
        passed += check("four-letter search is capped at 475254 candidates", totalCandidates(4) == 475_254);

        byte[] salt = "0123456789abcdef".getBytes(StandardCharsets.UTF_8);
        byte[] first = pbkdf2("demo", salt, 1_000);
        byte[] second = pbkdf2("demo", salt, 1_000);
        passed += check("PBKDF2 repeats for identical password, salt, and cost", MessageDigest.isEqual(first, second));
        passed += check("PBKDF2 rejects a different password", !MessageDigest.isEqual(
                first, pbkdf2("different", salt, 1_000)));
        passed += check("PBKDF2 differs with another salt", !MessageDigest.isEqual(
                first, pbkdf2("demo", "fedcba9876543210".getBytes(StandardCharsets.UTF_8), 1_000)));
        passed += check("UTF-8 encodes é as c3a9", "c3a9".equals(hex("é".getBytes(StandardCharsets.UTF_8))));
        passed += check("UTF-8 encodes café in five bytes", "café".getBytes(StandardCharsets.UTF_8).length == 5);
        System.out.println(passed + "/" + passed + " self-tests passed.");
    }

    private static int check(String description, boolean condition) {
        if (!condition) throw new AssertionError("Self-test failed: " + description);
        System.out.println("PASS  " + description);
        return 1;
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
        int patternPenalty = 0;
        if (containsCommonPattern(lowercase)) {
            patternPenalty++;
            feedback.add("Avoid common words, names, and predictable sequences.");
        }
        if (hasRepeatedCharacters(password)) {
            patternPenalty++;
            feedback.add("Avoid repeating the same character several times.");
        }
        if (hasSequentialRun(lowercase)) {
            patternPenalty++;
            feedback.add("Avoid alphabetic or numeric runs such as abc or 123.");
        }
        if (hasRepeatedBlock(lowercase)) {
            patternPenalty++;
            feedback.add("Avoid repeating a word or block inside the password.");
        }
        score = Math.max(0, score - Math.min(2, patternPenalty));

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
        double entropyBits = password.isEmpty()
                ? 0.0
                : password.length() * (Math.log(characterSetSize) / Math.log(2));
        return new PasswordReport(password.length(), score, rating, color,
                characterSetSize, searchSpace, entropyBits, feedback);
    }

    private static boolean containsCommonPattern(String password) {
        String[] patterns = {"password", "qwerty", "letmein", "welcome", "admin", "iloveyou",
                "monkey", "dragon", "football", "baseball", "secret", "changeme", "1234", "abcd"};
        for (String pattern : patterns) {
            if (password.contains(pattern)) return true;
        }
        return false;
    }

    private static boolean hasRepeatedCharacters(String password) {
        int run = 1;
        for (int index = 1; index < password.length(); index++) {
            if (password.charAt(index) == password.charAt(index - 1)) {
                run++;
                if (run >= 3) return true;
            } else {
                run = 1;
            }
        }
        return false;
    }

    private static boolean hasSequentialRun(String password) {
        for (int index = 0; index + 2 < password.length(); index++) {
            int first = password.charAt(index);
            int second = password.charAt(index + 1);
            int third = password.charAt(index + 2);
            if ((second == first + 1 && third == second + 1)
                    || (second == first - 1 && third == second - 1)) return true;
        }
        return false;
    }

    private static boolean hasRepeatedBlock(String password) {
        for (int blockLength = 2; blockLength <= password.length() / 2; blockLength++) {
            for (int start = 0; start + blockLength * 2 <= password.length(); start++) {
                String first = password.substring(start, start + blockLength);
                String second = password.substring(start + blockLength, start + blockLength * 2);
                if (first.equals(second)) return true;
            }
        }
        return false;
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
        button.setToolTipText(text);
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

    private static String binary(int value) {
        return String.format("%8s", Integer.toBinaryString(value & 0xff)).replace(' ', '0');
    }

    private static class HashGuardFrame extends JFrame {
        private final JTabbedPane tabs = new JTabbedPane();
        private JLabel navigationLabel;
        private JButton previousLabButton;
        private JButton nextLabButton;

        private JPasswordField strengthInput;
        private JLabel strengthRating;
        private JLabel strengthScore;
        private JLabel strengthSearch;
        private JLabel strengthEntropy;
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
        private SwingWorker<SpeedResult, Void> speedWorker;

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

        private JPasswordField verifyCreateInput;
        private JPasswordField verifyConfirmInput;
        private JPasswordField verifyCandidateInput;
        private JLabel verifyStatus;
        private JTextArea verifyOutput;
        private byte[] verificationSalt;
        private byte[] verificationHash;

        private JPasswordField byteInput;
        private JTextArea byteOutput;
        private ByteGraphic byteGraphic;

        private JTextArea demoLog;
        private JProgressBar demoProgress;
        private JButton demoStart;
        private JButton demoStop;
        private JButton demoLabButton;
        private JLabel demoNowShowing;
        private int demoTargetIndex = -1;
        private SwingWorker<Void, DemoUpdate> demoWorker;

        HashGuardFrame() {
            super("HashGuard | Password Security Lab");
            setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
            setMinimumSize(new Dimension(1080, 720));
            setSize(1280, 840);
            setLocationRelativeTo(null);
            getContentPane().setBackground(BACKGROUND);
            setLayout(new BorderLayout());
            setJMenuBar(buildMenuBar());

            JPanel north = new JPanel(new BorderLayout());
            north.setBackground(BACKGROUND);
            north.add(buildHeader(), BorderLayout.NORTH);
            north.add(buildNavigationBar(), BorderLayout.SOUTH);
            add(north, BorderLayout.NORTH);
            styleTabs();
            tabs.addTab("Guided Demo", buildGuidedDemoTab());
            tabs.addTab("Strength Lab", buildStrengthTab());
            tabs.addTab("Hash + Salt", buildHashTab());
            tabs.addTab("Speed Lab", buildSpeedTab());
            tabs.addTab("Brute-Force Visualizer", buildBruteForceTab());
            tabs.addTab("Verification", buildVerificationTab());
            tabs.addTab("Byte Inspector", buildByteInspectorTab());
            tabs.addChangeListener(event -> updateNavigationState());
            add(tabs, BorderLayout.CENTER);
            add(buildFooter(), BorderLayout.SOUTH);
            updateNavigationState();
        }

        private JMenuBar buildMenuBar() {
            JMenuBar menuBar = new JMenuBar();
            menuBar.setBackground(SURFACE);
            menuBar.setBorder(BorderFactory.createEmptyBorder(3, 12, 3, 12));

            JMenu file = menu("File");
            addMenuItem(file, "Reset all labs", this::resetAll, "control R");
            file.addSeparator();
            addMenuItem(file, "Exit", this::dispose, "control Q");

            JMenu navigate = menu("Navigate");
            JMenu startHere = menu("Start here");
            startHere.add(labMenuItem(LAB_NAMES[0], 0, "control 1"));
            navigate.add(startHere);

            JMenu understand = menu("Understand the data");
            understand.add(labMenuItem(LAB_NAMES[1], 1, "control 2"));
            understand.add(labMenuItem(LAB_NAMES[6], 6, "control 7"));
            navigate.add(understand);

            JMenu protect = menu("Protect passwords");
            protect.add(labMenuItem(LAB_NAMES[2], 2, "control 3"));
            protect.add(labMenuItem(LAB_NAMES[5], 5, "control 6"));
            navigate.add(protect);

            JMenu measure = menu("Measure & simulate");
            measure.add(labMenuItem(LAB_NAMES[3], 3, "control 4"));
            measure.add(labMenuItem(LAB_NAMES[4], 4, "control 5"));
            navigate.add(measure);
            navigate.addSeparator();
            addMenuItem(navigate, "Previous lab", this::previousLab, null);
            addMenuItem(navigate, "Next lab", this::nextLab, null);

            JMenu demo = menu("Guided demo");
            addMenuItem(demo, "Run guided demo", () -> {
                selectLab(0);
                startGuidedDemo();
            }, "F5");
            addMenuItem(demo, "Stop guided demo", this::stopGuidedDemo, "shift F5");

            JMenu help = menu("Help");
            addMenuItem(help, "Quick tour", () -> {
                selectLab(0);
                showHelp();
            }, "F1");
            addMenuItem(help, "Safety boundaries", this::showSafety, null);
            addMenuItem(help, "About HashGuard", this::showAbout, null);

            menuBar.add(file);
            menuBar.add(navigate);
            menuBar.add(demo);
            menuBar.add(help);
            return menuBar;
        }

        private JMenu menu(String title) {
            JMenu menu = new JMenu(title);
            menu.setForeground(TEXT);
            return menu;
        }

        private void addMenuItem(JMenu menu, String label, Runnable action, String accelerator) {
            JMenuItem item = new JMenuItem(label);
            if (accelerator != null) item.setAccelerator(KeyStroke.getKeyStroke(accelerator));
            item.addActionListener(event -> action.run());
            menu.add(item);
        }

        private JMenuItem labMenuItem(String label, int index, String accelerator) {
            JMenuItem item = new JMenuItem(label);
            if (accelerator != null) item.setAccelerator(KeyStroke.getKeyStroke(accelerator));
            item.addActionListener(event -> selectLab(index));
            return item;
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

            JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
            actions.setOpaque(false);
            JButton start = actionButton("Start here", GREEN);
            start.setToolTipText("Open the guided demo");
            start.addActionListener(event -> selectLab(0));
            JButton help = actionButton("Quick tour", CYAN);
            help.setToolTipText("Explain the labs and the safety boundaries");
            help.addActionListener(event -> showHelp());
            JButton reset = actionButton("Reset all", new Color(125, 143, 173));
            reset.setToolTipText("Return every lab to its classroom sample");
            reset.addActionListener(event -> resetAll());
            actions.add(start);
            actions.add(help);
            actions.add(reset);
            actions.add(badge);

            header.add(titleBlock, BorderLayout.WEST);
            header.add(actions, BorderLayout.EAST);
            return header;
        }

        private JPanel buildNavigationBar() {
            JPanel bar = new JPanel(new BorderLayout(12, 0));
            bar.setBackground(SURFACE);
            bar.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(1, 0, 1, 0, BORDER),
                    BorderFactory.createEmptyBorder(8, 26, 8, 26)));

            JLabel path = mutedLabel("LEARNING PATH  •  START HERE  →  UNDERSTAND  →  PROTECT  →  SIMULATE");
            path.setFont(new Font("Monospaced", Font.BOLD, 11));
            bar.add(path, BorderLayout.WEST);

            navigationLabel = bodyLabel("1 / 7  •  Guided Demo");
            navigationLabel.setHorizontalAlignment(SwingConstants.CENTER);
            navigationLabel.setFont(new Font("SansSerif", Font.BOLD, 14));
            bar.add(navigationLabel, BorderLayout.CENTER);

            JPanel controls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
            controls.setOpaque(false);
            previousLabButton = actionButton("← Previous", new Color(125, 143, 173));
            nextLabButton = actionButton("Next lab →", CYAN);
            previousLabButton.setToolTipText("Go to the previous lab");
            nextLabButton.setToolTipText("Go to the next lab");
            previousLabButton.addActionListener(event -> previousLab());
            nextLabButton.addActionListener(event -> nextLab());
            controls.add(previousLabButton);
            controls.add(nextLabButton);
            bar.add(controls, BorderLayout.EAST);
            return bar;
        }

        private void styleTabs() {
            tabs.setBackground(BACKGROUND);
            tabs.setForeground(TEXT);
            tabs.setFont(new Font("SansSerif", Font.BOLD, 13));
            tabs.setBorder(BorderFactory.createEmptyBorder(0, 18, 0, 18));
            tabs.setTabLayoutPolicy(JTabbedPane.SCROLL_TAB_LAYOUT);
        }

        private void selectLab(int index) {
            if (index >= 0 && index < tabs.getTabCount()) {
                tabs.setSelectedIndex(index);
                tabs.requestFocusInWindow();
            }
        }

        private void previousLab() {
            int selected = tabs.getSelectedIndex();
            if (selected > 0) selectLab(selected - 1);
        }

        private void nextLab() {
            int selected = tabs.getSelectedIndex();
            if (selected < tabs.getTabCount() - 1) selectLab(selected + 1);
        }

        private void updateNavigationState() {
            int selected = tabs.getSelectedIndex();
            if (selected < 0 || navigationLabel == null) return;
            navigationLabel.setText((selected + 1) + " / " + tabs.getTabCount()
                    + "  •  " + LAB_NAMES[selected]);
            previousLabButton.setEnabled(selected > 0);
            nextLabButton.setEnabled(selected < tabs.getTabCount() - 1);
        }

        private JPanel buildFooter() {
            JPanel footer = new JPanel(new BorderLayout());
            footer.setBackground(BACKGROUND);
            footer.setBorder(BorderFactory.createEmptyBorder(8, 26, 14, 26));
            footer.add(mutedLabel("Educational prototype • Never enter a real password"), BorderLayout.WEST);
            footer.add(mutedLabel("Java Swing • SHA-256 • PBKDF2"), BorderLayout.EAST);
            return footer;
        }

        private JPanel buildGuidedDemoTab() {
            JPanel root = new JPanel(new BorderLayout(16, 16));
            root.setBackground(BACKGROUND);
            root.setBorder(BorderFactory.createEmptyBorder(18, 8, 10, 8));

            JPanel intro = titledCard("GUIDED PRESENTATION MODE",
                    "A repeatable six-step walkthrough for a class demo or project teaser.");
            JPanel introBody = new JPanel(new BorderLayout(12, 0));
            introBody.setOpaque(false);
            JLabel description = bodyLabel("Press Start and HashGuard will demonstrate the same ideas in a controlled order: "
                    + "password patterns, bytes, avalanche behavior, salted storage, deliberate work, and a bounded search.");
            description.setVerticalAlignment(SwingConstants.TOP);
            JPanel descriptionBlock = new JPanel();
            descriptionBlock.setOpaque(false);
            descriptionBlock.setLayout(new BoxLayout(descriptionBlock, BoxLayout.Y_AXIS));
            descriptionBlock.add(description);
            demoNowShowing = mutedLabel("Current focus: press Start guided demo to begin.");
            demoNowShowing.setBorder(BorderFactory.createEmptyBorder(8, 0, 0, 0));
            descriptionBlock.add(demoNowShowing);
            introBody.add(descriptionBlock, BorderLayout.CENTER);
            JPanel demoButtons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
            demoButtons.setOpaque(false);
            demoStart = actionButton("Start guided demo", CYAN);
            demoStop = actionButton("Stop", new Color(125, 143, 173));
            demoLabButton = actionButton("Open related lab", GREEN);
            demoLabButton.setToolTipText("Open the lab connected to the current guided-demo step");
            demoLabButton.setEnabled(false);
            demoStop.setEnabled(false);
            demoStart.addActionListener(event -> startGuidedDemo());
            demoStop.addActionListener(event -> stopGuidedDemo());
            demoLabButton.addActionListener(event -> selectLab(demoTargetIndex));
            demoButtons.add(demoStart);
            demoButtons.add(demoStop);
            demoButtons.add(demoLabButton);
            introBody.add(demoButtons, BorderLayout.EAST);
            intro.add(introBody, BorderLayout.CENTER);
            root.add(intro, BorderLayout.NORTH);

            JPanel logCard = titledCard("LIVE WALKTHROUGH", "Every line explains what the audience should notice.");
            demoLog = outputArea();
            demoLog.setText("Ready. Start the guided demo when you are presenting.\n");
            demoProgress = new JProgressBar(0, 100);
            demoProgress.setStringPainted(true);
            demoProgress.setString("0 / 6 steps");
            demoProgress.setForeground(CYAN);
            demoProgress.setBackground(new Color(12, 19, 34));
            demoProgress.setBorder(BorderFactory.createLineBorder(BORDER));
            JPanel logBody = new JPanel(new BorderLayout(0, 12));
            logBody.setOpaque(false);
            logBody.add(new JScrollPane(demoLog), BorderLayout.CENTER);
            logBody.add(demoProgress, BorderLayout.SOUTH);
            logCard.add(logBody, BorderLayout.CENTER);

            JPanel notes = titledCard("PRESENTATION CUES", "Use these moments to connect the interface to the computer-organization concepts.");
            JTextArea cueText = outputArea();
            cueText.setFont(BODY_FONT);
            cueText.setText("1. Point out that the same input becomes UTF-8 bytes in memory.\n\n"
                    + "2. Show that SHA-256 always emits a fixed-size digest, but a tiny input change changes many positions.\n\n"
                    + "3. Explain that salts prevent identical passwords from sharing identical stored values.\n\n"
                    + "4. Compare a fast integrity hash with a deliberately expensive password-storage function.\n\n"
                    + "5. Emphasize that the brute-force tab is a local, lowercase-only toy visualization.");
            notes.add(new JScrollPane(cueText), BorderLayout.CENTER);

            JPanel lower = new JPanel(new GridLayout(1, 2, 16, 0));
            lower.setOpaque(false);
            lower.add(logCard);
            lower.add(notes);
            root.add(lower, BorderLayout.CENTER);
            return root;
        }

        private JPanel buildVerificationTab() {
            JPanel root = new JPanel(new BorderLayout(16, 16));
            root.setBackground(BACKGROUND);
            root.setBorder(BorderFactory.createEmptyBorder(18, 8, 10, 8));

            JPanel formCard = titledCard("PASSWORD VERIFICATION LAB",
                    "Create a salted PBKDF2 record, then verify a candidate without storing the plaintext.");
            JPanel form = new JPanel(new GridLayout(4, 2, 10, 10));
            form.setOpaque(false);
            form.add(mutedLabel("New sample password"));
            verifyCreateInput = new JPasswordField("DemoPass7!");
            styleTextField(verifyCreateInput);
            verifyCreateInput.setToolTipText("Classroom sample only; do not use a real password");
            form.add(verifyCreateInput);
            form.add(mutedLabel("Confirm sample password"));
            verifyConfirmInput = new JPasswordField("DemoPass7!");
            styleTextField(verifyConfirmInput);
            form.add(verifyConfirmInput);
            form.add(mutedLabel("Candidate to verify"));
            verifyCandidateInput = new JPasswordField("DemoPass7!");
            styleTextField(verifyCandidateInput);
            form.add(verifyCandidateInput);
            form.add(mutedLabel("Actions"));
            JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
            buttons.setOpaque(false);
            JButton create = actionButton("Create record", GREEN);
            JButton verify = actionButton("Verify candidate", CYAN);
            JButton clear = actionButton("Clear", new Color(125, 143, 173));
            create.addActionListener(event -> createVerificationRecord());
            verify.addActionListener(event -> verifyPassword());
            clear.addActionListener(event -> resetVerification());
            buttons.add(create);
            buttons.add(verify);
            buttons.add(clear);
            form.add(buttons);
            formCard.add(form, BorderLayout.CENTER);
            root.add(formCard, BorderLayout.NORTH);

            JPanel recordCard = titledCard("IN-MEMORY STORED RECORD", "Only the random salt and derived hash are shown; the sample plaintext is not written to the record.");
            JPanel recordBody = new JPanel(new BorderLayout(0, 12));
            recordBody.setOpaque(false);
            verifyStatus = bodyLabel("No record yet. Create one to begin.");
            verifyStatus.setForeground(MUTED);
            recordBody.add(verifyStatus, BorderLayout.NORTH);
            verifyOutput = outputArea();
            verifyOutput.setText("No stored record yet.\n");
            recordBody.add(new JScrollPane(verifyOutput), BorderLayout.CENTER);
            recordCard.add(recordBody, BorderLayout.CENTER);

            JPanel explanation = titledCard("WHY THIS MATTERS", "Verification recomputes the same derived value and compares bytes.");
            JTextArea explanationText = outputArea();
            explanationText.setFont(BODY_FONT);
            explanationText.setText("A real application stores:\n\n"
                    + "• a random salt\n"
                    + "• the derived password hash\n"
                    + "• the algorithm and cost settings\n\n"
                    + "When a user signs in, the server hashes the candidate with the stored salt and compares the results. "
                    + "The plaintext password should never be needed after record creation.");
            explanation.add(new JScrollPane(explanationText), BorderLayout.CENTER);

            JPanel lower = new JPanel(new GridLayout(1, 2, 16, 0));
            lower.setOpaque(false);
            lower.add(recordCard);
            lower.add(explanation);
            root.add(lower, BorderLayout.CENTER);
            return root;
        }

        private JPanel buildByteInspectorTab() {
            JPanel root = new JPanel(new BorderLayout(16, 16));
            root.setBackground(BACKGROUND);
            root.setBorder(BorderFactory.createEmptyBorder(18, 8, 10, 8));

            JPanel inputCard = titledCard("BYTE-LEVEL INSPECTOR",
                    "Follow a sample string from text into UTF-8 bytes, hexadecimal, and binary.");
            JPanel inputRow = new JPanel(new BorderLayout(10, 0));
            inputRow.setOpaque(false);
            byteInput = new JPasswordField("Orbit7!Sky");
            styleTextField(byteInput);
            byteInput.setToolTipText("Type a sample; the byte map updates live");
            JCheckBox show = new JCheckBox("Show sample");
            styleCheckBox(show);
            show.addActionListener(event -> byteInput.setEchoChar(show.isSelected() ? (char) 0 : '•'));
            JButton inspect = actionButton("Inspect bytes", CYAN);
            inspect.addActionListener(event -> updateBytes());
            JPanel controls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
            controls.setOpaque(false);
            controls.add(show);
            controls.add(inspect);
            inputRow.add(byteInput, BorderLayout.CENTER);
            inputRow.add(controls, BorderLayout.EAST);
            inputCard.add(inputRow, BorderLayout.CENTER);
            root.add(inputCard, BorderLayout.NORTH);

            JPanel tableCard = titledCard("MEMORY VIEW", "Each row is one byte; non-ASCII characters may occupy multiple UTF-8 bytes.");
            byteOutput = outputArea();
            tableCard.add(new JScrollPane(byteOutput), BorderLayout.CENTER);
            JPanel graphicCard = titledCard("BYTE MAP", "The graphic makes the fixed-width byte representation visible at a glance.");
            byteGraphic = new ByteGraphic();
            graphicCard.add(byteGraphic, BorderLayout.CENTER);
            JPanel lower = new JPanel(new GridLayout(1, 2, 16, 0));
            lower.setOpaque(false);
            lower.add(tableCard);
            lower.add(graphicCard);
            root.add(lower, BorderLayout.CENTER);

            addDocumentListener(byteInput, this::updateBytes);
            updateBytes();
            return root;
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
            strengthInput.setToolTipText("Type a classroom sample; feedback updates as you type");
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
            strengthEntropy = mutedLabel("Estimated entropy: calculating...");
            strengthEntropy.setAlignmentX(LEFT_ALIGNMENT);
            scoreBody.add(Box.createVerticalStrut(8));
            scoreBody.add(strengthRating);
            scoreBody.add(Box.createVerticalStrut(2));
            scoreBody.add(strengthScore);
            scoreBody.add(Box.createVerticalStrut(16));
            scoreBody.add(strengthMeter);
            scoreBody.add(Box.createVerticalStrut(14));
            scoreBody.add(strengthSearch);
            scoreBody.add(Box.createVerticalStrut(4));
            scoreBody.add(strengthEntropy);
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
            tips.setText("GOOD PASSWORD HABITS\n\n"
                    + "• Prefer a long passphrase over a short complicated word.\n"
                    + "• Avoid names, dates, repeated characters, and common patterns.\n"
                    + "• Never reuse an important password.\n\n"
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
            hashInput.setToolTipText("Use a sample password only; this value stays local");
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
            speedInput.setToolTipText("The benchmark runs locally on this machine");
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
            bruteInput.setToolTipText("Only lowercase targets from 1 to 4 characters are accepted");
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
            strengthEntropy.setText(String.format("Estimated entropy: %.1f bits  •  character set: %d", 
                    report.entropyBits(), report.characterSetSize()));
            strengthFeedback.setText(report.feedback().isEmpty()
                    ? "This sample uses a strong mix of length and character types with no obvious pattern flags."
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
                    + "HASH A:   " + hex(pbkdf2(password, saltA, PBKDF2_ITERATIONS)) + "\n\n"
                    + "SALT B:   " + hex(saltB) + "\n"
                    + "HASH B:   " + hex(pbkdf2(password, saltB, PBKDF2_ITERATIONS)) + "\n\n"
                    + "Same password + different random salt = different stored result.");
        }

        private void startGuidedDemo() {
            if (demoWorker != null && !demoWorker.isDone()) return;
            demoLog.setText("Starting guided walkthrough…\n\n");
            demoProgress.setValue(0);
            demoProgress.setString("0 / 6 steps");
            demoTargetIndex = -1;
            demoNowShowing.setText("Current focus: preparing the walkthrough…");
            demoLabButton.setEnabled(false);
            demoStart.setEnabled(false);
            demoStop.setEnabled(true);

            demoWorker = new SwingWorker<>() {
                protected Void doInBackground() throws Exception {
                    String weak = "password123";
                    String sample = "Orbit7!Sky";
                    PasswordReport weakReport = analyzePassword(weak);
                    PasswordReport sampleReport = analyzePassword(sample);
                    publish(new DemoUpdate(1, "The checker flags '" + weak + "' as " + weakReport.rating()
                            + " and rates the mixed sample " + sampleReport.rating() + "."));
                    Thread.sleep(400);

                    byte[] sampleBytes = sample.getBytes(StandardCharsets.UTF_8);
                    publish(new DemoUpdate(2, "The sample becomes " + sampleBytes.length
                            + " UTF-8 bytes: " + hex(sampleBytes) + "."));
                    Thread.sleep(400);

                    String firstHash = hex(hash(sampleBytes));
                    String secondHash = hex(hash((sample + "!").getBytes(StandardCharsets.UTF_8)));
                    int changedPositions = 0;
                    for (int index = 0; index < firstHash.length(); index++) {
                        if (firstHash.charAt(index) != secondHash.charAt(index)) changedPositions++;
                    }
                    publish(new DemoUpdate(3, "Adding one character changes " + changedPositions
                            + " of " + firstHash.length() + " hexadecimal digest positions."));
                    Thread.sleep(400);

                    byte[] saltA = randomSalt();
                    byte[] saltB = randomSalt();
                    byte[] storedA = pbkdf2(sample, saltA, PBKDF2_ITERATIONS);
                    byte[] storedB = pbkdf2(sample, saltB, PBKDF2_ITERATIONS);
                    publish(new DemoUpdate(4, "The same password gets two different PBKDF2 values because the salts differ: "
                            + !MessageDigest.isEqual(storedA, storedB) + "."));
                    Thread.sleep(400);

                    long shaStart = System.nanoTime();
                    for (int index = 0; index < 2_000; index++) hash(sampleBytes);
                    double shaMillis = (System.nanoTime() - shaStart) / 1_000_000.0;
                    long pbkdfStart = System.nanoTime();
                    pbkdf2(sample, saltA, PBKDF2_ITERATIONS);
                    double pbkdfMillis = (System.nanoTime() - pbkdfStart) / 1_000_000.0;
                    publish(new DemoUpdate(5, String.format("Fast SHA-256 finished 2,000 operations in %.2f ms; one PBKDF2 run took %.2f ms.",
                            shaMillis, pbkdfMillis)));
                    Thread.sleep(400);

                    long targetAttempt = 1;
                    while (!"cat".equals(candidateForAttempt(targetAttempt))) targetAttempt++;
                    publish(new DemoUpdate(6, "The bounded visualizer reaches the toy target 'cat' after "
                            + formatNumber(targetAttempt) + " candidates."));
                    return null;
                }

                protected void process(List<DemoUpdate> updates) {
                    for (DemoUpdate update : updates) appendDemoUpdate(update);
                }

                protected void done() {
                    if (isCancelled()) {
                        demoLog.append("\nWalkthrough stopped.\n");
                    } else {
                        demoProgress.setValue(100);
                        demoProgress.setString("6 / 6 steps complete");
                        demoLog.append("\nWalkthrough complete.\n");
                    }
                    demoStart.setEnabled(true);
                    demoStop.setEnabled(false);
                    demoLabButton.setEnabled(demoTargetIndex >= 0);
                }
            };
            demoWorker.execute();
        }

        private void appendDemoUpdate(DemoUpdate update) {
            int progress = Math.min(100, update.step() * 100 / 6);
            demoProgress.setValue(progress);
            demoProgress.setString(update.step() + " / 6 steps");
            demoLog.append(String.format("STEP %d  %s%n%n", update.step(), update.message()));
            demoLog.setCaretPosition(demoLog.getDocument().getLength());
            updateDemoTarget(update.step());
        }

        private void updateDemoTarget(int step) {
            int[] targets = {1, 6, 2, 5, 3, 4};
            if (step < 1 || step > targets.length) return;
            demoTargetIndex = targets[step - 1];
            demoNowShowing.setText("Current focus: " + LAB_NAMES[demoTargetIndex]
                    + "  •  use “Open related lab” to explore it");
            demoLabButton.setEnabled(true);
        }

        private void stopGuidedDemo() {
            if (demoWorker != null) demoWorker.cancel(true);
        }

        private void createVerificationRecord() {
            String password = passwordText(verifyCreateInput);
            String confirmation = passwordText(verifyConfirmInput);
            if (password.isEmpty()) {
                setVerificationError("Enter a sample password first.");
                return;
            }
            if (!password.equals(confirmation)) {
                setVerificationError("The two sample passwords do not match.");
                return;
            }

            verificationSalt = randomSalt();
            verificationHash = pbkdf2(password, verificationSalt, PBKDF2_ITERATIONS);
            verifyStatus.setForeground(GREEN);
            verifyStatus.setText("Record created. The plaintext is not part of the stored record.");
            verifyOutput.setText("ALGORITHM: PBKDF2WithHmacSHA256\n"
                    + "ITERATIONS: " + PBKDF2_ITERATIONS + "\n"
                    + "SALT:       " + hex(verificationSalt) + "\n"
                    + "DERIVED HASH:" + hex(verificationHash) + "\n\n"
                    + "The next verification recomputes a hash with this salt and compares the bytes.");
        }

        private void verifyPassword() {
            if (verificationSalt == null || verificationHash == null) {
                setVerificationError("Create an in-memory record before verifying a candidate.");
                return;
            }
            String candidate = passwordText(verifyCandidateInput);
            if (candidate.isEmpty()) {
                setVerificationError("Enter a candidate sample password.");
                return;
            }
            byte[] candidateHash = pbkdf2(candidate, verificationSalt, PBKDF2_ITERATIONS);
            if (MessageDigest.isEqual(verificationHash, candidateHash)) {
                verifyStatus.setForeground(GREEN);
                verifyStatus.setText("MATCH: the candidate produced the same derived bytes.");
            } else {
                verifyStatus.setForeground(RED);
                verifyStatus.setText("NO MATCH: the candidate produced different derived bytes.");
            }
        }

        private void setVerificationError(String message) {
            verifyStatus.setForeground(RED);
            verifyStatus.setText(message);
        }

        private void resetVerification() {
            verificationSalt = null;
            verificationHash = null;
            verifyCreateInput.setText("");
            verifyConfirmInput.setText("");
            verifyCandidateInput.setText("");
            verifyStatus.setForeground(MUTED);
            verifyStatus.setText("No record yet. Create one to begin.");
            verifyOutput.setText("No stored record yet.\n");
        }

        private void updateBytes() {
            String input = passwordText(byteInput);
            byte[] bytes = input.getBytes(StandardCharsets.UTF_8);
            StringBuilder output = new StringBuilder();
            output.append("TEXT: ").append(input).append('\n');
            output.append("UTF-8 BYTE COUNT: ").append(bytes.length).append("\n\n");
            output.append("INDEX  DISPLAY  DEC  HEX   BINARY\n");
            output.append("-----  -------  ---  ----  --------\n");
            for (int index = 0; index < bytes.length; index++) {
                int value = bytes[index] & 0xff;
                String display = value >= 32 && value <= 126 ? "'" + (char) value + "'" : "·";
                output.append(String.format("%5d  %-7s  %3d  %02X    %s%n",
                        index, display, value, value, binary(value)));
            }
            output.append("\nUTF-8 is variable-width: one visible character can occupy one or more bytes.");
            byteOutput.setText(output.toString());
            byteOutput.setCaretPosition(0);
            byteGraphic.setBytes(bytes);
        }

        private void runSpeedComparison() {
            speedButton.setEnabled(false);
            speedStatus.setText("Running local benchmark…");
            shaTimeLabel.setText("measuring…");
            pbkdfTimeLabel.setText("measuring…");
            slowdownLabel.setText("measuring…");
            comparisonChart.setValues(0, 0);

            String password = passwordText(speedInput);
            speedWorker = new SwingWorker<>() {
                protected SpeedResult doInBackground() {
                    byte[] bytes = password.getBytes(StandardCharsets.UTF_8);
                    byte[] salt = randomSalt();
                    int shaAttempts = 10_000;
                    int pbkdfAttempts = 3;
                    int iterations = PBKDF2_ITERATIONS;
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
                    } catch (java.util.concurrent.CancellationException exception) {
                        speedStatus.setText("Benchmark reset.");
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
            speedWorker.execute();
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

        private void resetAll() {
            if (bruteWorker != null) bruteWorker.cancel(true);
            if (demoWorker != null) demoWorker.cancel(true);

            strengthInput.setText("Orbit7!Sky");
            hashInput.setText("Orbit7!Sky");
            speedInput.setText("Orbit7!Sky");
            bruteInput.setText("test");
            updateHash();
            updateSalt();
            runSpeedReset();

            bruteStart.setEnabled(true);
            bruteStop.setEnabled(false);
            bruteInput.setEnabled(true);
            bruteStatus.setForeground(TEXT);
            bruteStatus.setText("Ready. Try a short sample such as 'test'.");
            bruteCandidate.setText("Current candidate: —");
            bruteAttempts.setText("Attempts: 0");
            bruteElapsed.setText("Elapsed: 0 ms");
            bruteProgress.setMaximum((int) totalCandidates(4));
            bruteProgress.setValue(0);
            bruteProgress.setString("0 / " + formatNumber(totalCandidates(4)));
            bruteGraphic.reset(totalCandidates(4));

            resetVerification();
            verifyCreateInput.setText("DemoPass7!");
            verifyConfirmInput.setText("DemoPass7!");
            verifyCandidateInput.setText("DemoPass7!");

            byteInput.setText("Orbit7!Sky");
            updateBytes();
            demoLog.setText("Ready. Start the guided demo when you are presenting.\n");
            demoProgress.setValue(0);
            demoProgress.setString("0 / 6 steps");
            demoStart.setEnabled(true);
            demoStop.setEnabled(false);
            demoTargetIndex = -1;
            demoNowShowing.setText("Current focus: press Start guided demo to begin.");
            demoLabButton.setEnabled(false);
            selectLab(0);
        }

        private void runSpeedReset() {
            if (speedWorker != null && !speedWorker.isDone()) speedWorker.cancel(true);
            speedButton.setEnabled(true);
            speedStatus.setText("Ready to run a local timing comparison.");
            shaTimeLabel.setText("—");
            pbkdfTimeLabel.setText("—");
            slowdownLabel.setText("—");
            comparisonChart.setValues(0, 0);
        }

        private void showHelp() {
            JOptionPane.showMessageDialog(this,
                    "Start with Guided Demo for a six-step presentation walkthrough.\n\n"
                            + "Use Navigate to move through the learning path:\n"
                            + "• Understand the data: Strength Lab and Byte Inspector\n"
                            + "• Protect passwords: Hash + Salt and Verification\n"
                            + "• Measure & simulate: Speed Lab and Brute-Force Visualizer\n\n"
                            + "You can also use Previous lab / Next lab, or Ctrl+1 through Ctrl+7.\n\n"
                            + "HashGuard is a local classroom prototype. Do not enter a real password.",
                    "HashGuard quick tour", JOptionPane.INFORMATION_MESSAGE);
        }

        private void showSafety() {
            JOptionPane.showMessageDialog(this,
                    "Safety boundaries\n\n"
                            + "• Use classroom samples only.\n"
                            + "• Nothing is sent over the network.\n"
                            + "• The brute-force visualizer accepts only lowercase samples up to four characters.\n"
                            + "• It does not attack accounts, websites, files, or saved passwords.\n"
                            + "• The displayed hashing values are for learning, not production password storage.",
                    "HashGuard safety", JOptionPane.WARNING_MESSAGE);
        }

        private void showAbout() {
            JOptionPane.showMessageDialog(this,
                    "HashGuard\nPassword security, made visible\n\n"
                            + "An educational Java Swing prototype connecting cybersecurity concepts to\n"
                            + "bytes, hashing, salts, algorithm cost, and bounded search.\n\n"
                            + "Built for a computer-organization final project demonstration.",
                    "About HashGuard", JOptionPane.INFORMATION_MESSAGE);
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

        SearchSpaceChart() {
            setOpaque(false);
        }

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

    private static class ByteGraphic extends JPanel {
        private byte[] bytes = new byte[0];

        ByteGraphic() {
            setOpaque(false);
            setPreferredSize(new Dimension(420, 260));
        }

        void setBytes(byte[] bytes) {
            this.bytes = java.util.Arrays.copyOf(bytes, bytes.length);
            repaint();
        }

        protected void paintComponent(Graphics graphics) {
            super.paintComponent(graphics);
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setColor(new Color(12, 19, 34));
            g.fillRoundRect(0, 0, getWidth(), getHeight(), 14, 14);
            g.setColor(MUTED);
            g.setFont(SMALL_FONT);
            g.drawString("UTF-8 BYTE CELLS", 14, 22);

            if (bytes.length == 0) {
                g.setColor(TEXT);
                g.drawString("No bytes yet", 14, 55);
                g.dispose();
                return;
            }

            int available = Math.max(100, getWidth() - 30);
            int columns = Math.max(1, available / 58);
            int cellWidth = Math.max(42, (available - (columns - 1) * 6) / columns);
            int cellHeight = 43;
            int rowGap = 9;
            int rowLimit = Math.max(1, (getHeight() - 74) / (cellHeight + rowGap));
            int visible = Math.min(bytes.length, columns * rowLimit);
            for (int index = 0; index < visible; index++) {
                int row = index / columns;
                int column = index % columns;
                int x = 15 + column * (cellWidth + 6);
                int y = 36 + row * (cellHeight + rowGap);
                int value = bytes[index] & 0xff;
                g.setColor(new Color(22, 79 + value / 5, 123 + value / 4));
                g.fillRoundRect(x, y, cellWidth, cellHeight, 8, 8);
                g.setColor(TEXT);
                g.setFont(new Font("Monospaced", Font.BOLD, 16));
                String hexValue = String.format("%02X", value);
                g.drawString(hexValue, x + cellWidth / 2 - g.getFontMetrics().stringWidth(hexValue) / 2, y + 19);
                g.setFont(new Font("SansSerif", Font.PLAIN, 10));
                g.setColor(MUTED);
                String indexLabel = "byte " + index;
                g.drawString(indexLabel, x + cellWidth / 2 - g.getFontMetrics().stringWidth(indexLabel) / 2, y + 35);
            }
            g.setColor(MUTED);
            g.setFont(SMALL_FONT);
            String footer = bytes.length > visible
                    ? "Showing " + visible + " of " + bytes.length + " bytes"
                    : bytes.length + " byte" + (bytes.length == 1 ? "" : "s") + " shown";
            g.drawString(footer, 15, getHeight() - 14);
            g.dispose();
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
                                  int characterSetSize, long searchSpace, double entropyBits,
                                  List<String> feedback) {}

    private record SpeedResult(double shaMillis, double pbkdfMillis, int iterations) {}

    private record BruteProgress(long attempts, String candidate) {}

    private record BruteResult(boolean found, long attempts, String candidate) {}

    private record DemoUpdate(int step, String message) {}
}
