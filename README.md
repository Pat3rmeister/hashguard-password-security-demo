# HashGuard

HashGuard is an educational Java command-line demonstrator for password security. It shows how password strength, character encoding, hashing, salting, and a small controlled brute-force search work.

> This project is for local classroom demonstrations only. The brute-force feature is intentionally limited to short lowercase passwords and never attacks accounts, websites, or files.

## Features

- Password-strength analysis with feedback
- SHA-256 hashing demonstration
- Salted vs. unsalted hash comparison
- Password bytes displayed as hexadecimal
- Controlled brute-force demonstration for passwords up to four lowercase letters
- Estimated search-space size based on length and character set

## Run

Requires Java 17 or newer.

```bash
javac -d out src/main/java/PasswordSecurityDemo.java
java -cp out PasswordSecurityDemo
```

## Planned extensions

- Add bcrypt or Argon2 timing comparisons
- Add a graphical interface
- Add charts for search-space growth
- Add unit tests and a small dictionary-pattern detector

## Educational focus

HashGuard connects cybersecurity concepts to computer organization by showing that passwords become bytes in memory, hashing performs repeated bit-level operations, and runtime/memory usage affect security decisions.
