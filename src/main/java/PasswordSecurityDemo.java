import java.util.Scanner;

/**
 * HashGuard prototype: a focused password-strength demonstrator.
 * This version is intentionally limited to local educational analysis.
 */
public class PasswordSecurityDemo {
    private static final Scanner INPUT = new Scanner(System.in);

    public static void main(String[] args) {
        System.out.println("========================================");
        System.out.println("          HASHGUARD PROTOTYPE");
        System.out.println("       Password Strength Checker");
        System.out.println("========================================");
        System.out.println("Enter a sample password to see how it scores.");
        System.out.println("Do not enter a real password.\n");

        while (true) {
            System.out.println("Stronger passwords typically have:");
            System.out.println("• 8 or more characters");
            System.out.println("• Uppercase and lowercase letters");
            System.out.println("• Numbers and special characters\n");
            System.out.print("Password (or type 'exit'): ");
            String password = INPUT.nextLine();
            if (password.equalsIgnoreCase("exit")) {
                System.out.println("Thanks for trying HashGuard!");
                break;
            }
            analyze(password);
            System.out.println();
        }
    }

    private static void analyze(String password) {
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
}
