# HashGuard

HashGuard is an educational Java command-line prototype for exploring password security. It currently checks password strength and demonstrates SHA-256 hashing and salting.

> This project is for classroom demonstration only. Never enter a real password.

## Current features

### 1. Password-strength checker

- Rates a sample password as weak, moderate, or strong
- Produces a score based on length and character variety
- Detects a few common words and predictable sequences
- Provides suggestions for improvement
- Displays a visual strength bar
- Estimates the size of the possible search space

### 2. SHA-256 hashing demo

- Displays the UTF-8 bytes of a sample password
- Generates a SHA-256 hash
- Shows how changing one character creates a very different hash

### 3. Salting demo

- Compares an unsalted hash with salted hashes
- Generates two random salts
- Shows how the same password can produce different stored hashes

## Running the program

Requires Java 17 or newer.

Using Java source-file mode:

~~~bash
java src/main/java/PasswordSecurityDemo.java
~~~

Or compile it first:

~~~bash
javac -d out src/main/java/PasswordSecurityDemo.java
java -cp out PasswordSecurityDemo
~~~

## Menu

~~~text
1. Check password strength
2. Demonstrate SHA-256 hashing
3. Demonstrate salting
4. Exit
~~~

## Planned extensions

- Add bcrypt or Argon2 timing comparisons
- Add a graphical interface
- Add a safe, controlled brute-force visualization
- Add charts and unit tests
- Expand the dictionary and pattern detector

## Educational focus

HashGuard connects cybersecurity concepts to computer organization by showing how text becomes bytes, how hashing transforms input, how salts change stored results, and how simple algorithms can analyze security-related input.
