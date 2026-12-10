# HashGuard

HashGuard is an educational Java command-line prototype that checks password strength and demonstrates SHA-256 hashing, salting, slow password hashing with PBKDF2, and a safe bounded brute-force visualization.

> This project is for local classroom demonstrations only. Never enter a real password.

## Features

- Password-strength analysis with feedback
- Clear weak, moderate, or strong rating
- Score based on length, character variety, and predictable patterns
- Suggestions for improving the password
- Visual strength bar and estimated search-space size
- SHA-256 hash demonstration
- Salted versus unsalted hash comparison
- Fast SHA-256 versus slow PBKDF2 timing comparison
- Safe brute-force visualization limited to lowercase sample passwords up to four characters

## Run

Requires Java 17 or newer.

~~~bash
javac -d out src/main/java/PasswordSecurityDemo.java
java -cp out PasswordSecurityDemo
~~~

## Menu

~~~text
1. Check password strength
2. Demonstrate SHA-256 hashing
3. Demonstrate salting
4. Compare fast and slow hashing
5. Visualize a safe brute-force search
6. Exit
~~~

The brute-force visualization only tests lowercase sample passwords up to four characters. It does not access accounts, websites, files, or saved passwords.

The slow-hashing demo uses PBKDF2 from the Java standard library as a classroom stand-in for bcrypt or Argon2. It shows why password storage should use a deliberately slow, salted, adaptive algorithm rather than a single fast SHA-256 operation.

## Planned extensions

- Add a graphical interface
- Add charts for search-space growth
- Add unit tests and a small dictionary-pattern detector

## Educational focus

HashGuard connects cybersecurity concepts to computer organization by showing how software analyzes input, estimates a search space, converts text into bytes, and uses hashing algorithms with different performance characteristics.
