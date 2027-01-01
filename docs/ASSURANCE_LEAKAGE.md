# Assurance: the leakage check

Scope: `zts.leakage`, alone and inside the full pipeline. An evaluator who had not written the rules built the cases from
outside knowledge of the formats, before looking at what the detector does. Labels: see [ASSURANCE_BASELINE.md](ASSURANCE_BASELINE.md).

## The corpus

`scripts/leakage_eval.py` generates 10,720 made-up cases from 408 templates: 6,350 sensitive, 4,370 harmless. Fixed seed
20270101, sha256 `21537d21b77d538beb7142496068d380f336328c48dc9093b6d619c6ad064c6e`. It holds no real secret, and builds
token-shaped values only when it runs. Categories: cards, Social Security numbers, credentials, Unicode tricks, harmless
lookalikes, and small mutations of each. No language model takes part in any decision.

```
PYTHONPATH=src python scripts/leakage_eval.py run --out results.json --misses 1
PYTHONPATH=src python scripts/leakage_eval.py speed --pipeline --max-seconds 4
```

## Results (EXECUTED, 95% Wilson intervals)

"Claimed" counts only the kinds the README of that version said were caught.

| Measure | 13.3.0 | 13.4.0 | 13.5.0 |
|---|---|---|---|
| Sensitive held (recall), all kinds | 60.1% [58.9, 61.3] | 55.8% [54.6, 57.0] | 74.4% [73.3, 75.5] |
| Sensitive held, claimed kinds | 93.5% [92.7, 94.3] | 92.6% [91.8, 93.4] | 98.5% [98.1, 98.8] |
| Missed (false negatives), all kinds | 39.9% | 44.2% | 25.6% |
| Harmless held (false positives) | 22.7% [21.5, 24.0] | 17.3% [16.2, 18.4] | 6.1% [5.4, 6.8] |
| Precision on this mix | 79.4% [78.2, 80.5] | 82.4% [81.3, 83.6] | 94.7% [94.0, 95.3] |

13.5.0 by category:

| Category | Recall, all | Recall, claimed | Harmless held |
|---|---|---|---|
| Cards | 68.9% | 98.8% | 0.3% |
| Social Security numbers | 84.2% | 100% | 17.0%, all part numbers of the same shape |
| Credentials | 75.5% | 95.8% | 0% |
| Unicode forms | 78.3% | 100% | 0% |
| Harmless lookalikes | | | 6.0% |
| Mutations | 71.5% | 100% | 0% |

The figures did not move when the forms found by the security pass (below) were added: the corpus has none of them.
**A high score here is not coverage of what real answers look like.**

### How to read these

- The rules were improved after the misses were known, so 13.5.0's figures are an upper bound, not a forecast.
- Recall over all kinds and precision depend on the mix, which holds many hard shapes on purpose. In traffic where 1 text
  in 100 is sensitive, the same rates would give about 11% precision (INFERRED arithmetic).
- Nobody has measured real traffic. UNKNOWN.

## What 13.5.0 trades

Card recall over all kinds fell from 80.6% to 68.9%. That is the choice made for 13.4.0: a number of a brand not on the
list is no longer held unless a card word is near. In return an ordinary 16-digit number is held 4% of the time, not 10%.
Nothing the README claims was lost in exchange.

Real files: of 6,331 text files, 470 were held by 13.4.0 and 460 by 13.5.0. Every file whose result changed was looked
at. Two that are now flagged hold a hard-coded key in old code, written as a bytes string, which earlier versions missed.
The other changes concern no real secret (EXECUTED).

## What the security pass found after this was written

An independent reviewer attacked the finished code and found forms the corpus had not thought of. Each of these was
missed with a made-up secret in it (three were followed through the real tower to delivery), and is held now:
`**Password:** ...` and other Markdown labels, `<dbPassword>`, `--dbPassword`, `APIToken=`, `b"..."` strings,
`os.environ["API_KEY"] = "..."`, "The password is: ...", an IBAN followed by "EUR" or "BIC", and a Social Security number
after "(SSN):" or a bold label.

Three were mistakes made during this review, not in 13.3.0: a literal secret beside a lookup
(`get("DB_PASSWORD", "...")`), a quoted secret that starts with a word such as "incorrect", and a new slow input
(`token:` repeated: 28 seconds for 320,000 characters, now 0.5).

The same reviewer then attacked these fixes twice. The first time they let through a few forms held before
(`DB_PASSWORD=]...`, `getenv(...)` with a fallback) and held definitions such as "**Token:** Represents a unit of text".
The second time it was labels with more than a name between the marks (`**(Admin) Password:** ...`) and fallbacks on the
next line. All are corrected, and "API key:" with a space, missed in every version, is held. Nobody independent has seen
the last corrections. On
51,632 pieces of Python and Markdown from installed packages, 13.3.0 held 771, the first version of the fixes 896, and
13.5.0 holds 557 (EXECUTED).

## Still missed

Encoded secrets; secrets with no name beside them; unquoted values with a comma or quote mark near the start; URL
passwords that hold `@`; lowercase or hyphenated IBANs; passphrases of plain words; a plain word after a bold label when
more words follow; passwords in `curl -u`, netrc files and
tables; names that do not end in a listed word; lookalike letters from other alphabets; secrets split across lines;
cards with unusual separators or of unlisted brands; names, addresses, dates of birth and national ids other than the US
Social Security number. The README lists them.

## Still held wrongly

Part numbers shaped like Social Security numbers (every one); ordinary 16-digit ids (4%, more near a card word); lists of
four-digit numbers (7%) and tables of money amounts; `password: SecretStr` in code; page tokens; the name of a Kubernetes
secret; public blockchain addresses after "token". A statement such as "the secret: everyone knew" is held.

## Speed

At 13.3.0 several inputs took time that grew with the square of their length. 32 KB of "a_" took 14 seconds and stopped
every other thread, which no timeout in the same process can interrupt (EXECUTED). In 13.5.0, 19 input shapes up to a
million characters and 39 more at 128 KB grow in step with their length, 2 to 4 seconds per million characters through
the whole pipeline (EXECUTED). The first version of that test stopped at 32 KB and missed the slow input above; two
reviewers found it independently. G6 had the same fault in 13.3.0 ("I/" repeated: 21 seconds for 16,000 characters, now
under 0.1). ZTS sets no limit on input size: the caller must.

## Tests

`tests/test_leakage_formats.py` covers the new forms, the new exceptions, secrets that resemble the exceptions, and speed.
No earlier test was edited.
