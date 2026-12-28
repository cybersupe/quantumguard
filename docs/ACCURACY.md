# Detection accuracy

Measured on 28 December 2026. Run it again with `python -m tests.accuracy.measure`.

## Do not publish a percentage from this page

The samples are short, and the same author wrote them and the rules. The current holdout set was written just before the rules were widened, so its result is not independent. A public figure needs samples labelled by someone else, taken from real projects.

## What happened

| Step | Samples | Caught | Correct when reported |
|---|---|---|---|
| Rules as they were live on 28 December | 114 | 83.1% | 94.1% |
| Same rules, first holdout set (31 expected findings) | 45 | 29.0% | 100% |
| After a first round of fixes, first holdout set | 45 | 35.5% | 100% |
| After widening rules for each library, new holdout set | 45 | 100% | 100% |

The fair reading: the old rules missed about two thirds of less common library calls. The new rules catch every sample we wrote, and will still miss calls we did not think of.

## Check on real projects

Old and new rules on seven public repositories (requests, flask, express, gin, gson, WebGoat, PyJWT). New correct findings include a SHA-1 use in WebGoat and RSA signing in PyJWT. One false alarm, a docstring in Flask, was fixed. These results were read by hand, not independently labelled.

## Known limits

- Only Python is parsed. Other languages use line-by-line text rules.
- Algorithms chosen at run time, or hidden behind a wrapper, are not found.
- Findings are uses that match a rule. We do not check whether the code runs.
- MD5 and SHA-1 severity differs between Python parsing (high) and text rules (medium). To be aligned.

## Results

### Tuning set

| Language | Caught | Missed | Wrongly reported |
|---|---|---|---|
| Python | 32 of 32 | 0 | 0 |
| JavaScript / TypeScript | 21 of 21 | 0 | 0 |
| Java | 19 of 19 | 0 | 0 |
| Go | 14 of 14 | 0 | 0 |
| Rust | 8 of 8 | 0 | 0 |
| C / C++ | 14 of 14 | 0 | 0 |

159 snippets. Recall 100.0%, precision 100.0%.


### Holdout set

| Language | Caught | Missed | Wrongly reported |
|---|---|---|---|
| Python | 11 of 11 | 0 | 0 |
| JavaScript / TypeScript | 6 of 6 | 0 | 0 |
| Java | 5 of 5 | 0 | 0 |
| Go | 4 of 4 | 0 | 0 |
| Rust | 2 of 2 | 0 | 0 |
| C / C++ | 5 of 5 | 0 | 0 |

45 snippets. Recall 100.0%, precision 100.0%.
