import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Scanner;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * HashGuard: an educational password-security demonstrator.
 * Never enter a real password into this classroom prototype.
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
                case "2" -> demonstrateHashing();
                case "3" -> demonstrateSalting();
                case "4" -> demonstrateSlowHashing();
                case "5" -> demonstrateBruteForce();
                case "6" -> {
                    System.out.println("Thanks for trying HashGuard!");
                    return;
                }
                default -> System.out.println("Please choose an option from 1 to 6.");
            }
            System.out.println();
        }
    }

    private static void printMenu() {
        System.out.println("========================================");
        System.out.println("          HASHGUARD PROTOTYPE");
        System.out.println("========================================");
        System.out.println("1. Check password strength");
        System.out.println("2. Demonstrate SHA-256 hashing");
        System.out.println("3. Demonstrate salting");
        System.out.println("4. Compare fast and slow hashing");
        System.out.println("5. Visualize a safe brute-force search");
        System.out.println("6. Exit");
        System.out.print("Choose an option: ");
    }

    private static void analyzePassword() {
        String password = readSamplePassword();
        int score = 0;
        StringBuilder feedback = new StringBuilder();

        if (password.length() >= 12) score += 2;
        else if (password.length() >= 8) score++;
        else feedback.append("• Use at least 8 characters; 12 or more is better.\n");

        if (password.matches(".*[a-z].*")) score++;
        else feedback.append("• Add lowercase letters.\n");
        if (password.matches(".*[A-Z].*")) score++;
        else feedback.append("• Add uppercase letters.\n");
        if (password.matches(".*\\d.*")) score++;
        else feedback.append("• Add numbers.\n");
        if (password.matches(".*[^a-zA-Z0-9].*")) score++;
        else feedback.append("• Add a special character.\n");

        String lowercase = password.toLowerCase();
        if (lowercase.contains("password") || lowercase.contains("qwerty")
                || lowercase.contains("1234")) {
            score = Math.max(0, score - 2);
            feedback.append("• Avoid common words and predictable sequences.\n");
        }

        String rating;
        String bar;
        if (score <= 2) {
            rating = "WEAK";
            bar = "██░░░░░░░░";
        } else if (score <= 4) {
            rating = "MODERATE";
            bar = "██████░░░░";
        } else {
            rating = "STRONG";
            bar = "██████████";
        }

        System.out.println("\n---------- Password Report ----------");
        System.out.println("Length: " + password.length() + " characters");
        System.out.println("Score:  " + score + "/6");
        System.out.println("Rating: " + rating);
        System.out.println("Strength: " + bar);
        System.out.println("Estimated search space: " + formatNumber(searchSpace(password))
                + " possible combinations");

        if (feedback.length() == 0) {
            System.out.println("Feedback: Good job! This password uses several strong characteristics.");
        } else {
            System.out.println("\nSuggestions:");
            System.out.print(feedback);
        }
        System.out.println("--------------------------------------");
        System.out.println("Note: This is an educational estimate, not a guarantee of security.");
    }

    private static void demonstrateHashing() {
        String password = readSamplePassword();
        byte[] original = password.getBytes(StandardCharsets.UTF_8);
        byte[] changed = (password + "!").getBytes(StandardCharsets.UTF_8);

        System.out.println("\n---------- SHA-256 Demo ----------");
        System.out.println("Original password bytes: " + hex(original));
        System.out.println("SHA-256 hash:             " + hex(hash(original)));
        System.out.println("\nChanging one character produces a very different hash:");
        System.out.println("Changed input hash:       " + hex(hash(changed)));
        System.out.println("----------------------------------");
        System.out.println("A hash is designed to be one-way and difficult to reverse.");
    }

    private static void demonstrateSlowHashing() {
        String password = readSamplePassword();
        byte[] passwordBytes = password.getBytes(StandardCharsets.UTF_8);
        byte[] salt = randomSalt();
        int iterations = 120_000;
        int shaAttempts = 10_000;
        int pbkdfAttempts = 3;

        hash(passwordBytes);
        pbkdf2(password, salt, iterations);

        long shaStart = System.nanoTime();
        for (int i = 0; i < shaAttempts; i++) hash(passwordBytes);
        long shaNanos = System.nanoTime() - shaStart;

        long pbkdfStart = System.nanoTime();
        for (int i = 0; i < pbkdfAttempts; i++) pbkdf2(password, salt, iterations);
        long pbkdfNanos = System.nanoTime() - pbkdfStart;

        double shaPerAttempt = shaNanos / 1_000_000.0 / shaAttempts;
        double pbkdfPerAttempt = pbkdfNanos / 1_000_000.0 / pbkdfAttempts;

        System.out.println("\n------ Fast vs. Slow Hashing ------");
        System.out.println("SHA-256 attempts tested: " + shaAttempts);
        System.out.printf("SHA-256 average time:    %.4f ms%n", shaPerAttempt);
        System.out.println("PBKDF2 iterations:        " + iterations);
        System.out.println("PBKDF2 attempts tested:   " + pbkdfAttempts);
        System.out.printf("PBKDF2 average time:      %.2f ms%n", pbkdfPerAttempt);
        System.out.printf("Slow hashing was about %.0fx slower in this run.%n",
                Math.max(1.0, pbkdfPerAttempt / Math.max(shaPerAttempt, 0.0001)));
        System.out.println("----------------------------------");
        System.out.println("Fast hashes are useful for integrity checks, but password storage should use a slow, salted, adaptive method.");
        System.out.println("This demo uses PBKDF2 from the Java standard library as a classroom stand-in for bcrypt or Argon2.");
    }

    private static void demonstrateSalting() {
        String password = readSamplePassword();
        byte[] passwordBytes = password.getBytes(StandardCharsets.UTF_8);
        byte[] saltA = randomSalt();
        byte[] saltB = randomSalt();

        System.out.println("\n----------- Salting Demo -----------");
        System.out.println("Unsalted hash: " + hex(hash(passwordBytes)));
        System.out.println("Salt A:        " + hex(saltA));
        System.out.println("Hash with A:   " + hex(hash(concat(saltA, passwordBytes))));
        System.out.println("\nSame password, different salt:");
        System.out.println("Salt B:        " + hex(saltB));
        System.out.println("Hash with B:   " + hex(hash(concat(saltB, passwordBytes))));
        System.out.println("------------------------------------");
        System.out.println("Salts make identical passwords produce different stored hashes.");
    }

    private static void demonstrateBruteForce() {
        System.out.println("\n------ Safe Brute-Force Visualization ------");
        System.out.println("This classroom demo only tests lowercase sample passwords up to 4 characters.");
        System.out.println("It does not access accounts, websites, files, or saved passwords.");
        System.out.print("Enter a lowercase sample target (1-4 letters): ");
        String target = INPUT.nextLine();

        if (!target.matches("[a-z]{1,4}")) {
            System.out.println("Canceled: use only 1-4 lowercase letters.");
            return;
        }

        long totalCandidates = 0;
        for (int length = 1; length <= target.length(); length++) {
            totalCandidates += power(26, length);
        }

        long[] attempts = {0};
        long start = System.nanoTime();
        boolean found = searchCandidates(new StringBuilder(), target, attempts);
        long elapsedNanos = System.nanoTime() - start;
        double elapsedMillis = elapsedNanos / 1_000_000.0;

        System.out.println("\nTarget length:       " + target.length());
        System.out.println("Possible candidates: " + formatNumber(totalCandidates));
        System.out.println("Attempts performed:  " + formatNumber(attempts[0]));
        System.out.printf("Elapsed time:         %.3f ms%n", elapsedMillis);
        if (elapsedNanos > 0) {
            System.out.printf("Search rate:          %.0f attempts/second%n",
                    attempts[0] * 1_000_000_000.0 / elapsedNanos);
        }
        System.out.println("Result:               " + (found ? "Target found." : "Target not found."));
        System.out.println("--------------------------------------------");
        System.out.println("Real passwords are much harder to search because they are longer and use larger character sets.");
    }

    private static boolean searchCandidates(StringBuilder candidate, String target, long[] attempts) {
        if (candidate.length() > target.length()) return false;
        if (candidate.length() > 0) {
            attempts[0]++;
            if (candidate.toString().equals(target)) return true;
        }

        if (candidate.length() == target.length()) return false;
        for (char letter = 'a'; letter <= 'z'; letter++) {
            candidate.append(letter);
            if (searchCandidates(candidate, target, attempts)) return true;
            candidate.deleteCharAt(candidate.length() - 1);
        }
        return false;
    }

    private static long power(int base, int exponent) {
        long result = 1;
        for (int i = 0; i < exponent; i++) result *= base;
        return result;
    }

    private static String readSamplePassword() {
        System.out.print("Enter a sample password (do not use a real one): ");
        return INPUT.nextLine();
    }

    private static long searchSpace(String password) {
        int characterSetSize = 0;
        if (password.matches(".*[a-z].*")) characterSetSize += 26;
        if (password.matches(".*[A-Z].*")) characterSetSize += 26;
        if (password.matches(".*\\d.*")) characterSetSize += 10;
        if (password.matches(".*[^a-zA-Z0-9].*")) characterSetSize += 32;
        if (characterSetSize == 0) characterSetSize = 1;

        double combinations = Math.pow(characterSetSize, password.length());
        return combinations >= Long.MAX_VALUE ? Long.MAX_VALUE : (long) combinations;
    }

    private static String formatNumber(long number) {
        if (number == Long.MAX_VALUE) return "more than 9 quintillion";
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
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(keySpec).getEncoded();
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
