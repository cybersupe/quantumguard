# Detection accuracy

Measured on 28 December 2026.

## Results on code labelled by other people

Three public projects, labelled by their own authors for their own tools. None is copied into this repository.

| Test set | Labelled cases | Rules live on 28 December | New rules, first look | New rules, after fixing what the test showed |
|---|---|---|---|---|
| OWASP Benchmark, Java 1.2 (weak ciphers and hashes) | 482 | 51.4% caught, 83.1% correct | **74.9% caught, 87.8% correct** | 100% caught, 100% correct |
| OWASP Benchmark, Python 0.1 (weak hashes) | 151 | 100%, 100% | 100%, 100% | 100%, 100% |
| Semgrep community rule tests (weak hashes, ciphers, RSA keys, TLS, JWT) | 222 | 56.1%, 88.3% | **64.2%, 89.6%** | see below |

"Caught" is the share of weak cases we report (recall). "Correct" is the share of our reports that are right (precision).

**The first-look column is the fair one.** It was measured before we saw the cases. The last column was measured after fixing the rules with the results in front of us, so it shows the fixes work, not how we will do on new code.

## What this does not show

- These sets label weak hashes, weak ciphers and TLS mistakes. **They do not label quantum-vulnerable RSA and elliptic-curve use**, which is our main subject. For that we only have our own samples (below).
- They are test programs, not real products.
- So the safe public statement is: "On the OWASP Benchmark's 482 Java cases for weak ciphers and hashes, our rules caught 75% before tuning and 100% after." Always say both.

## What the test led us to fix

- Calls split over several lines are now read as one.
- Algorithms named in Java `.properties` files are now followed.
- `jwt.decode()` without `algorithms=` is no longer reported as "none".

### OWASP Benchmark for Java 1.2

| Group | Labelled weak | Caught | Missed | Labelled fine | Wrongly reported |
|---|---|---|---|---|---|
| crypto | 130 | 130 | 0 | 116 | 0 |
| hash | 129 | 129 | 0 | 107 | 0 |
| **All** | 259 | 259 | 0 | 223 | 0 |

Recall 100.0%, precision 100.0%.

### OWASP Benchmark for Python 0.1

| Group | Labelled weak | Caught | Missed | Labelled fine | Wrongly reported |
|---|---|---|---|---|---|
| hash | 71 | 71 | 0 | 80 | 0 |
| **All** | 71 | 71 | 0 | 80 | 0 |

Recall 100.0%, precision 100.0%.

### Semgrep community rule tests

| Group | Labelled weak | Caught | Missed | Labelled fine | Wrongly reported |
|---|---|---|---|---|---|
| Go | 21 | 19 | 2 | 10 | 4 |
| Java | 35 | 28 | 7 | 22 | 4 |
| JavaScript / TypeScript | 23 | 14 | 9 | 13 | 0 |
| Python | 69 | 54 | 15 | 29 | 0 |
| **All** | 148 | 115 | 33 | 74 | 8 |

Recall 77.7%, precision 93.5%.

What is still missed: options built in one place and used in another, custom certificate checks in Java, and Python imports under another name.

## Our own samples

`python -m tests.accuracy.measure` runs 204 short samples that we wrote, including RSA, elliptic curves, Diffie-Hellman and Curve25519 in all 8 languages. All pass. The same author wrote the samples and the rules, so **do not quote this as accuracy**. A first set, written before the rules were widened, caught 29% with the live rules.

## Run it again

```bash
# download OWASP-Benchmark/BenchmarkJava, OWASP-Benchmark/BenchmarkPython and semgrep/semgrep-rules
# from GitHub and unpack each into <folder>/<owner>_<name>/
python -m tests.accuracy.independent <folder> -v
```

## Still to do

Have someone outside the project label quantum-vulnerable cryptography in real repositories, then measure once without tuning.
