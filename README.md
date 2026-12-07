# HashGuard

HashGuard is an educational Java command-line prototype that checks password strength and explains how a password could be improved.

> This project is for local classroom demonstrations only. Do not enter a real password.

## Current prototype

- Clear weak, moderate, or strong rating
- Score based on length, character variety, and predictable patterns
- Suggestions for improving the password
- Visual strength bar
- Estimated search-space size based on length and character set

## Run

Requires Java 17 or newer.

```bash
javac -d out src/main/java/PasswordSecurityDemo.java
java -cp out PasswordSecurityDemo
```

## Planned extensions

- Add SHA-256 hashing and salting demonstrations
- Add bcrypt or Argon2 timing comparisons
- Add a graphical interface
- Add a safe, controlled brute-force visualization
- Add charts and unit tests

## Educational focus

HashGuard connects cybersecurity concepts to computer organization by showing how software analyzes input, estimates a search space, and uses simple algorithms to make a security-related decision.
