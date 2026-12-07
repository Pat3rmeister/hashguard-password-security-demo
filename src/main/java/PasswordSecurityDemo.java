import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Scanner;

/**
 * HashGuard: an educational password-security demonstrator.
 * This program intentionally limits brute-force demonstrations to short,
 * lowercase-only sample passwords.
 */
public class PasswordSecurityDemo {
    private static final Scanner INPUT = new Scanner(System.in);
    private static final SecureRandom RANDOM = new SecureRandom();

    public static void main(String[] args) {
        while (true) {
            printMenu();
            String choice = INPUT.nextLine().trim();

            switch (choice) {
                case "1" -> analyzePassword();
                case "2" -> hashPassword();
                case "3" -> compareSalts();
                case "4" -> showBytes();
                case "5" -> bruteForceDemo();
                case "6" -> {
                    System.out.println("Thanks for using HashGuard.");
                    return;
                }
                default -> System.out.println("Please choose an option from 1 to 6.");
            }
            System.out.println();
        }
    }

    private static void printMenu() {
        System.out.println("=== HASHGUARD: PASSWORD SECURITY DEMONSTRATOR ===");
        System.out.println("1. Analyze password strength");
        System.out.println("2. Generate SHA-256 hash");
        System.out.println("3. Compare salted and unsalted hashes");
        System.out.println("4. View password as UTF-8 bytes");
        System.out.println("5. Run safe brute-force demonstration");
        System.out.println("6. Exit");
        System.out.print("Choose an option: ");
    }

    private static void analyzePassword() {
        String password = readPassword();
        int score = 0;
        StringBuilder feedback = new StringBuilder();

        if (password.length() >= 12) score += 2;
        else if (password.length() >= 8) score++;
        else feedback.append("- Use at least 8 characters; 12+ is better.\n");

        if (password.matches(".*[a-z].*")) score++;
        else feedback.append("- Add lowercase letters.\n");
        if (password.matches(".*[A-Z].*")) score++;
        else feedback.append("- Add uppercase letters.\n");
        if (password.matches(".*\\d.*")) score++;
        else feedback.append("- Add numbers.\n");
        if (password.matches(".*[^a-zA-Z0-9].*")) score++;
        else feedback.append("- Add a special character.\n");

        String lower = password.toLowerCase();
        if (lower.contains("password") || lower.contains("qwerty") || lower.contains("1234")) {
            score = Math.max(0, score - 2);
            feedback.append("- Avoid common words or predictable sequences.\n");
        }

        String rating = score <= 2 ? "Weak" : score <= 4 ? "Moderate" : "Strong";
        long combinations = searchSpace(password);
        System.out.println("\nRating: " + rating + " (score " + score + "/6)");
        System.out.println("Estimated possible combinations for this character mix: " + combinations);
        if (feedback.length() > 0) System.out.println("Suggestions:\n" + feedback);
    }

    private static void hashPassword() {
        String password = readPassword();
        System.out.println("SHA-256: " + hex(hash(password.getBytes(StandardCharsets.UTF_8))));
        System.out.println("A one-character change creates a completely different-looking hash.");
    }

    private static void compareSalts() {
        String password = readPassword();
        byte[] saltA = randomSalt();
        byte[] saltB = randomSalt();
        byte[] bytes = password.getBytes(StandardCharsets.UTF_8);

        System.out.println("\nUnsalted hash: " + hex(hash(bytes)));
        System.out.println("Salt A: " + hex(saltA));
        System.out.println("Salted with A: " + hex(hash(concat(saltA, bytes))));
        System.out.println("Salt B: " + hex(saltB));
        System.out.println("Salted with B: " + hex(hash(concat(saltB, bytes))));
        System.out.println("\nThe password stayed the same, but different salts produced different hashes.");
    }

    private static void showBytes() {
        String password = readPassword();
        byte[] bytes = password.getBytes(StandardCharsets.UTF_8);
        System.out.println("UTF-8 bytes: " + hex(bytes));
        System.out.println("Byte count: " + bytes.length);
    }

    private static void bruteForceDemo() {
        System.out.print("Enter a lowercase sample password (1-4 letters): ");
        String target = INPUT.nextLine();
        if (!target.matches("[a-z]{1,4}")) {
            System.out.println("For safety, use only 1-4 lowercase letters.");
            return;
        }

        long attempts = 0;
        long start = System.nanoTime();
        String found = null;
        for (int length = 1; length <= 4 && found == null; length++) {
            found = search("", target, length);
            attempts += attemptsFor(target, length, found != null);
        }
        double milliseconds = (System.nanoTime() - start) / 1_000_000.0;
        System.out.println("Found sample password: " + found);
        System.out.println("Attempts: " + attempts);
        System.out.println("Demonstration time: " + String.format("%.3f", milliseconds) + " ms");
        System.out.println("This illustrates why short passwords are vulnerable to guessing.");
    }

    private static String search(String prefix, String target, int length) {
        if (prefix.length() == length) return prefix.equals(target) ? prefix : null;
        for (char c = 'a'; c <= 'z'; c++) {
            String result = search(prefix + c, target, length);
            if (result != null) return result;
        }
        return null;
    }

    private static long attemptsFor(String target, int length, boolean found) {
        if (target.length() != length) return (long) Math.pow(26, length);
        long before = 0;
        for (int i = 1; i < length; i++) before += (long) Math.pow(26, i);
        long within = 0;
        for (int i = 0; i < target.length(); i++) within += (target.charAt(i) - 'a') * (long) Math.pow(26, length - i - 1);
        return before + within + (found ? 1 : 0);
    }

    private static String readPassword() {
        System.out.print("Enter a sample password: ");
        return INPUT.nextLine();
    }

    private static long searchSpace(String password) {
        int characters = 0;
        if (password.matches(".*[a-z].*")) characters += 26;
        if (password.matches(".*[A-Z].*")) characters += 26;
        if (password.matches(".*\\d.*")) characters += 10;
        if (password.matches(".*[^a-zA-Z0-9].*")) characters += 32;
        if (characters == 0) characters = 1;
        double value = Math.pow(characters, password.length());
        return value > Long.MAX_VALUE ? Long.MAX_VALUE : (long) value;
    }

    private static byte[] hash(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    private static byte[] randomSalt() {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        return salt;
    }

    private static byte[] concat(byte[] first, byte[] second) {
        byte[] combined = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, combined, first.length, second.length);
        return combined;
    }

    private static String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder();
        for (byte value : bytes) result.append(String.format("%02x", value & 0xff));
        return result.toString();
    }
}
