# HashGuard architecture

HashGuard is intentionally a single-file Java Swing prototype so it can be
run directly from a class project checkout without a build system or external
dependencies.

```mermaid
flowchart TD
    A[Sample input] --> B[PasswordSecurityDemo]
    B --> C[Strength analysis]
    B --> D[UTF-8 byte view]
    B --> E[SHA-256 digest]
    B --> F[Salted PBKDF2]
    F --> G[Verification comparison]
    B --> H[Bounded SwingWorker demos]
    H --> I[Timing and brute-force graphics]
    J[Menu hierarchy and lab navigation] --> B
```

## Main pieces

- `analyzePassword` calculates a classroom score, pattern warnings, estimated
  entropy, and a character-set search space.
- `hash` performs the fast SHA-256 demonstration.
- `pbkdf2` derives a salted password-storage value using the Java standard
  library.
- `HashGuardFrame` owns the tabs, grouped menu hierarchy, learning-path
  navigation, and keeps all interactions local to the desktop process.
- `SwingWorker` keeps timing, PBKDF2, guided-demo, and toy-search work off the
  Swing event-dispatch thread so the interface remains responsive.
- The Guided Demo exposes the related lab for each step, while Previous/Next
  controls and keyboard shortcuts make the sequence easy to present.
- The custom `JPanel` classes draw the meter, digest cells, timing bars,
  byte map, and brute-force progress graphic.

## Safety boundaries

- No network requests are made by the application.
- The brute-force visualizer accepts only lowercase targets from 1–4
  characters.
- Password values are classroom samples and are not written to disk.
- The verification tab stores only its generated salt and derived hash while
  the window is open.

## Verification command

The source includes a dependency-free smoke test for the core transformations:

```bash
java src/main/java/PasswordSecurityDemo.java --self-test
```

It checks pattern scoring, entropy calculation, candidate enumeration,
repeatable PBKDF2 output, password separation, and UTF-8 encoding.
