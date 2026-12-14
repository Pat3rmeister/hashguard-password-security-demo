# HashGuard

HashGuard is an educational Java desktop prototype that makes password-security
concepts visible through an interactive Swing interface. It connects
cybersecurity ideas to computer organization by showing how ordinary text is
analyzed, converted into bytes, hashed, salted, and processed at different
costs.

> This project is for local classroom demonstrations only. Never enter a real
> password. The brute-force feature is intentionally limited to short
> lowercase samples and never attacks accounts, websites, files, or saved
> passwords.

## What is included

The app opens seven focused labs:

- **Guided Demo** — a repeatable six-step presentation walkthrough.
- **Strength Lab** — live score, strength meter, entropy estimate, search-space
  chart, and feedback for common words, sequences, repeated characters, and
  repeated blocks.
- **Hash + Salt** — SHA-256 avalanche-effect graphic and two salted PBKDF2
  results for the same sample input.
- **Speed Lab** — measured SHA-256 versus PBKDF2 timing bars on the local
  machine.
- **Brute-Force Visualizer** — animated bounded lowercase candidate search with
  a progress meter and live telemetry.
- **Verification** — creates an in-memory salt + derived-hash record and
  verifies a candidate using a constant-time byte comparison.
- **Byte Inspector** — maps sample text to UTF-8 bytes, decimal, hexadecimal,
  binary, and a graphical byte-cell view.

## Navigation and interaction

HashGuard is organized as a learning path instead of a flat collection of
screens:

- **Start here** — Guided Demo
- **Understand the data** — Strength Lab and Byte Inspector
- **Protect passwords** — Hash + Salt and Verification
- **Measure & simulate** — Speed Lab and Brute-Force Visualizer

Use the **Navigate** menu, the visible **Previous lab / Next lab** controls, or
`Ctrl+1` through `Ctrl+7` to jump between labs. During the Guided Demo, the
**Open related lab** button follows the current step so a presenter can move
from an explanation directly into the matching interactive visualization.

The header also includes Start here, quick-tour, reset-all, and safety guidance
controls.

## Run the graphical app

Requires Java 17 or newer.

```bash
java src/main/java/PasswordSecurityDemo.java
```

To compile it first instead:

```bash
javac -d out src/main/java/PasswordSecurityDemo.java
java -cp out PasswordSecurityDemo
```

For a terminal-only launch check:

```bash
java src/main/java/PasswordSecurityDemo.java --cli
```

For the dependency-free core test suite (24 checks with individual PASS lines):

```bash
java src/main/java/PasswordSecurityDemo.java --self-test
```

## Security concepts demonstrated

The slow-hashing demo uses PBKDF2 from the Java standard library as a
classroom stand-in for bcrypt or Argon2. It shows why password storage should
use a deliberately slow, salted, adaptive algorithm rather than one fast
SHA-256 operation. The application is not a production password manager and
does not send input over the network.

## Project documentation

- [Demo script](docs/demo-script.md) — a ready-to-use 3–5 minute presentation
  plan.
- [Test results](docs/test-results.md) — expected and observed results for 24
  normal and edge-case checks.
- [Architecture notes](docs/architecture.md) — data flow, implementation
  pieces, and safety boundaries.
- [MIT License](LICENSE)

## Educational focus

HashGuard makes the relationship between software and the machine visible:
text becomes bytes, bytes become fixed-size digest values, salts change stored
records, and algorithm cost changes how quickly guesses can be processed.
