# Test results

Environment: OpenJDK 21.0.13.1, Linux. Run on December 13, 2026 (Pacific time). Command from the repository root:

```bash
java src/main/java/PasswordSecurityDemo.java --self-test
```

**Result: 24/24 checks passed.** The checks call the actual application functions. The console prints one PASS line per check and stops on a failure.

| # | Input or operation | Expected | Observed |
| --- | --- | --- | --- |
| 1 | Score `password123` | WEAK | WEAK, PASS |
| 2 | Score `Orbit7!Sky` | STRONG | STRONG, PASS |
| 3 | Compare scores | Weak lower than strong | Lower, PASS |
| 4 | Inspect `password123` feedback | Common-pattern warning | Present, PASS |
| 5 | Inspect `aaabB7!` feedback | Repeated-character warning | Present, PASS |
| 6 | Inspect `abcX7!yz` feedback | Sequence warning | Present, PASS |
| 7 | Inspect `echoechoX7!` feedback | Repeated-block warning | Present, PASS |
| 8 | Score empty input | Entropy estimate 0 | 0, PASS |
| 9 | Score `a` | Search space 26 | 26, PASS |
| 10 | SHA-256 of `Orbit7!Sky` | 32 bytes | 32, PASS |
| 11 | Hash same bytes twice | Equal digests | Equal, PASS |
| 12 | Append `!` and hash | Different digest | Different, PASS |
| 13 | Enumerate attempt 1 | `a` | `a`, PASS |
| 14 | Enumerate attempt 26 | `z` | `z`, PASS |
| 15 | Enumerate attempt 27 | `aa` | `aa`, PASS |
| 16 | Enumerate attempt 2,074 | `cat` | `cat`, PASS |
| 17 | Final four-letter attempt | `zzzz` | `zzzz`, PASS |
| 18 | Count lengths 1–4 | 475,254 | 475,254, PASS |
| 19 | PBKDF2, same input/salt/cost twice | Equal derived bytes | Equal, PASS |
| 20 | PBKDF2, change password | Different derived bytes | Different, PASS |
| 21 | PBKDF2, change salt | Different derived bytes | Different, PASS |
| 22 | UTF-8 encode `é` | Hex `c3a9` | `c3a9`, PASS |
| 23 | UTF-8 encode `café` | Five bytes | Five, PASS |
| 24 | Estimate entropy for `Orbit7!Sky` | Above 30 bits | Above 30, PASS |

The suite does not automate Swing button clicks or confirm the visual layout. The recorded demonstration should show those interactions. Timing values and random salts are not asserted because they vary by run.
