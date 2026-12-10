# HashGuard

HashGuard is an educational Java desktop prototype that makes password-security concepts visible through an interactive Java Swing interface. It demonstrates password strength, SHA-256 hashing, salting, slow password hashing with PBKDF2, and a safe bounded brute-force visualization.

> This project is for local classroom demonstrations only. The brute-force feature is intentionally limited to short lowercase passwords and never attacks accounts, websites, or files.

## Features

- Password-strength analysis with live feedback
- Clear weak, moderate, or strong rating
- Interactive strength meter
- Search-space growth chart
- SHA-256 avalanche-effect visualization
- Salted PBKDF2 storage comparison
- Fast SHA-256 versus slow PBKDF2 timing bars
- Animated brute-force candidate search with progress telemetry
- Four-character maximum and lowercase-only safety boundary

## Run the graphical app

Requires Java 17 or newer.

~~~bash
java src/main/java/PasswordSecurityDemo.java
~~~

The app opens a desktop window with four labs:

- Strength Lab: live scoring, a strength meter, feedback, and a search-space growth chart
- Hash + Salt: SHA-256 avalanche visualization and salted PBKDF2 output
- Speed Lab: measured SHA-256/PBKDF2 timing bars
- Brute-Force Visualizer: animated candidate search with a progress bar and live telemetry

To compile it first instead:

~~~bash
javac -d out src/main/java/PasswordSecurityDemo.java
java -cp out PasswordSecurityDemo
~~~

For a terminal-only launch check, pass the --cli argument:

~~~bash
java src/main/java/PasswordSecurityDemo.java --cli
~~~

The brute-force visualization only tests lowercase sample passwords up to four characters. It does not access accounts, websites, files, or saved passwords.

The slow-hashing demo uses PBKDF2 from the Java standard library as a classroom stand-in for bcrypt or Argon2. It shows why password storage should use a deliberately slow, salted, adaptive algorithm rather than a single fast SHA-256 operation.

## Planned extensions

- Add charts for additional password-pattern categories
- Add unit tests and a small dictionary-pattern detector

## Educational focus

HashGuard connects cybersecurity concepts to computer organization by showing how software analyzes input, converts text into bytes, estimates a search space, visualizes memory-sized data, and compares algorithms with different performance characteristics.
