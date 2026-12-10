# HashGuard demo script

This is a short 3–5 minute presentation plan for the Java prototype. Use only
the built-in sample values. Do not enter a real password.

## 1. Open with the goal

Say:

> HashGuard is an educational password-security lab. It turns invisible
> operations—character analysis, byte encoding, hashing, salting, and work
> factor—into visual evidence.

Open the **Guided Demo** tab from **Start here** in the menu and press **Start
guided demo**. Let the six steps finish once so the audience sees the complete
story. As each step appears, use **Open related lab** to jump directly to the
matching visualization, then return with **Previous lab** or **Next lab**.

## 2. Show the password checker

Choose **Navigate → Understand the data → Strength Lab** and type the sample
`password123`, then `Orbit7!Sky`.
Point out:

- the score and meter change as the input changes;
- common words, repeated characters, and sequences receive pattern warnings;
- the search-space estimate grows with length and character-set size;
- the entropy number is an estimate, not a security guarantee.

Emphasize that a long, memorable passphrase is usually more useful than a
short password that only adds one symbol.

## 3. Connect text to computer organization

Choose **Navigate → Understand the data → Byte Inspector**. Use `Orbit7!Sky`,
then try a non-ASCII sample such as
`café`.

Explain that the program does not hash an abstract “word.” Java converts the
text into UTF-8 bytes, and those bytes are what the hash function processes.
The table shows decimal, hexadecimal, and binary views of the same byte.

## 4. Explain the avalanche effect and salt

Choose **Navigate → Protect passwords → Hash + Salt** and press **Generate
SHA-256**. The two digest strips show
that appending one character changes many hexadecimal positions even though
the input change was tiny.

Press **Generate two salts**. The password is the same, but two random salts
produce different PBKDF2 results. This is why a database should not contain
one identical hash for every user who chose the same password.

## 5. Demonstrate verification

Choose **Navigate → Protect passwords → Verification** and press **Create
record**. Explain that the displayed
record contains the salt, algorithm, cost, and derived hash—not the plaintext.
Leave the candidate as `DemoPass7!` and press **Verify candidate** to show a
match. Change one character and verify again to show a no-match result.

## 6. Compare cost and close with the safety boundary

Choose **Navigate → Measure & simulate → Speed Lab** and press **Run
comparison**. Explain that SHA-256 is fast,
which is useful for integrity checks, while PBKDF2 deliberately performs much
more work per password guess.

If time remains, choose **Navigate → Measure & simulate → Brute-Force
Visualizer** and search for `cat`. Point out the four-character maximum and
lowercase-only boundary. It is a local toy visualization only; it does not
connect to accounts, websites, files, or saved passwords.

Close with:

> HashGuard makes the security tradeoff visible: better password storage uses
> random salts and deliberate computation, while the computer still processes
> ordinary text as bytes underneath.
