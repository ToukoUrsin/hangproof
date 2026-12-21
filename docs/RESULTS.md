# Results and evidence

What the [README](../README.md) summarises, in full: the outage replays, the comparison with other tools on cited datasets, real releases and published patches, every edge case by the test that pins it, the fuzzer and mutation tester, and how AI tools were used. Every number is printed from the committed results by `python3 -m bench.readme_numbers`, and `tests/test_bench.py` fails if this page and the results disagree.

## Replaying the outages that motivate hangproof

At 13:42 UTC on 2 July 2019 an engineer on Cloudflare's firewall team deployed a minor change to the rules for XSS detection. One regular expression in it exhausted every CPU core that handles HTTP traffic on Cloudflare's network, worldwide, and the service went down for 27 minutes ([post-mortem](https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/)). Three years earlier a post with roughly 20,000 consecutive whitespace characters on one comment line took Stack Overflow down for 34 minutes the same way ([post-mortem](https://stackstatus.tumblr.com/post/147710624694/outage-postmortem-july-20-2016)).

```
python3 -m hangproof demo cloudflare      # also: demo stackoverflow
```

Real output, also in [docs/demo-cloudflare.txt](demo-cloudflare.txt). 512 double quotes and an exclamation mark keep `re.search` busy for seconds (3.64 s in this run; the exact time depends on the machine), and the time grows polynomially (static degree 4). The best rewrite hangproof found means the same and defuses this attack, but its prover still finds a hang at 65,537 characters, so it is shown as a partial, never as a fix. Input lengths and times depend on the machine's CPU; this run was made on a 2 vCPU Linux sandbox:

```
Cloudflare WAF rule, 2 July 2019: it exhausted every CPU core that handles HTTP/HTTPS traffic on Cloudflare's network worldwide, and the service went down for 27 minutes. https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/
HANGS: re.search took 3.64 s on a 513-character input (polynomial, degree 4); severe: under 1,000 characters of input are enough
pattern  P = r'''(?:(?:\"|'|\]|\}|\\|\d|(?:nan|infinity|true|false|null|undefined|symbol|math)|\`|\-|\+)+[)]*;?((?:\s|-|~|!|{}|\|\||\+)*.*(?:.*=.*)))'''
attack   re.search(P, '"' * 512 + '!')
where    re.search retrying at every start position, then (?:"|'|\]|\}|\\|\d|nan|infinity|true|false|null|undefined|symbol|math|`|\-|\+)+ then .* then .*
why      re.search tries every start in a run of '"' * n, and from each start 3 loops ((?:"|'|\]|\}|\\|\d|nan|infini… (79 characters) and .* at column 114 and .* at column 116) can share out the rest of the run: about n^4 steps in all (in the pattern as CPython parses it: (?:"|'|\]|\}|\\|\d|nan|infini… (121 characters))
curve        chars        time
               ...  (2 shorter inputs not shown)
                 5   < 0.01 ms
                 9   < 0.01 ms
                17   < 0.01 ms
                33   < 0.01 ms
                65   < 0.01 ms
               129       22 ms
               257      256 ms
               513      3.64 s  <- hang
growth   ~n^3.7
partial  Partial rewrite: still hangs at 65,537 chars; it defuses the attack above, but it is not a fix
         not a fix, do not copy: r'''(?<!["'\]\}\\\d`\-\+])(?:["'\]\}\\\d]|(?:nan|infinity|true|false|null|undefined|symbol|math)|[`\-\+])++\)*+;?+((?:[\s\-\~!]|\{\}|\|\||\+)*+.*=.*+)'''
         1. single-character alternatives: "|'|\]|\}|\\|\d -> ["'\]\}\\\d]
         2. single-character alternatives: `|\-|\+ -> [`\-\+]
         3. single-character alternatives: \s|\-|\~|! -> [\s\-\~!]
         4. adjacent repeats: .*.* -> .*
         ... 6 more steps (--json has every step)
         residual worst case: static: polynomial, degree 2; measured growth ~n^2.2 (over 0.5 s at 50,000 chars): defuses this attack, still not linear
```

## Measured against other tools

The table numbers come from `bench/numbers.json`, written by `bash bench/run.sh` (it installs the two comparison tools into `bench/_work/` only; hangproof itself needs nothing); the real-release numbers come from `bench/scan_known.json` and `bench/patch_vs_fix.json`. `python3 -m bench.readme_numbers` prints every number below. Without pip or npm, `python3 -m bench.spot_check` re-runs hangproof on a seeded sample of 20 advisory rows (`--heldout` adds the 40 held-out advisory rows) and compares each verdict with `bench/numbers.json`, separating run-to-run noise from real differences; the default sample takes about 35 s on a 4-core Mac. Method, noise and failure cases: [bench/METHOD.md](../bench/METHOD.md).

**The question each tool answers:** given a regex and the way the code calls it, can some input make CPython's `re` take more than 1 second? A tool's attack counts only if the bench, timing it again in a separate process, sees `re` pass 1 second on at most 100,000 characters.

**Development set** (`data/regexes.json`): 413 real regexes that compile in Python (the file's 423 rows include 10 that do not), each copied from its cited source. 191 come from published ReDoS advisories; the rest are published fixes and regexes from popular Python projects.

| tool | recall on advisory regexes | precision vs advisory labels | advisory regexes with a measured hang | median seconds per regex |
|---|---|---|---|---|
| **hangproof** | 0.969 | 0.749 | 184 | 0.0045 |
| recheck 4.6.2 | 0.942 | 0.783 | 170 | 0.0229 |
| regexploit 1.0.0 | 0.209 | 0.909 | 39 | 0.0003 |
| safe-regex rule (star height) | 0.482 | 0.487 | 0 | 0.0001 |

- hangproof proved a hang on **184 of 191** advisory regexes; replaying recheck's attacks in Python gave 170. Paired bootstrap of the difference: +0.073 of the 191 (95% CI 0.037 to 0.11). The static recall difference is +0.026 (95% CI 0.005 to 0.052). Between two runs of the bench, up to 5 attacks per tool that land near the 1 s line at the 100,000-character cap can flip; `bench/METHOD.md` lists them as run-to-run noise.
- Precision against the published labels looks low for hangproof and recheck because the labels are not the truth for Python: 49 of the regexes labelled safe (23 of 88 published fixes and 26 of 134 regexes from popular Python projects) measurably hang CPython's `re` under the call mode recorded for them. On the development set, against measured hangs, hangproof's static verdict has recall 1.000 and precision 0.943. Those 49 are counted but not named in this public repository: they may be unreported problems in current releases.

**Held-out set** (`data/heldout.json`): 80 regexes, 40 from advisories published 2024 to 2026, collected and labelled by a separate agent that never saw hangproof. It was committed at 05:46 UTC on 19 December (commit e3905fd), before hangproof's engine was first committed at 06:52 UTC (e1baeb0). It has been scored again each time the bench was re-run on a newer hangproof: static recall 0.850 in the first run, then 0.925, 0.900, 0.925 and, in the latest run, 0.950, against recheck's 0.825 every time. Only the first, 0.850, is a clean held-out score: the later versions were built after the earlier held-out results had been seen, so read them as development numbers. What the repository can prove is narrower: no held-out regex or id appears in hangproof's source or its tests (`HeldOutNotInCodeTest`). The table shows the latest run.

| tool | recall on advisory regexes | precision vs advisory labels | advisory regexes with a measured hang | median seconds per regex |
|---|---|---|---|---|
| **hangproof** | 0.950 | 1.000 | 35 | 0.0022 |
| recheck 4.6.2 | 0.825 | 1.000 | 32 | 0.0048 |
| regexploit 1.0.0 | 0.250 | 1.000 | 3 | 0.0002 |
| safe-regex rule (star height) | 0.375 | 0.625 | 0 | 0.0001 |

On the held-out set hangproof's static recall is 0.950 against recheck's 0.825 (difference +0.125, 95% CI 0.025 to 0.225) and it proves 35 hangs against 32 (95% CI -0.025 to 0.2, not clear with 40 regexes). The first, clean run scored 0.850 here, so treat the held-out difference as small. regexploit, the tool a Python user would `pip install`, proves 3 of 40.

**Where Python is not JavaScript.** recheck reasons with JavaScript's semantics; CPython compiles some patterns differently. `python3 -m bench.python_only` runs 13 constructs whose verdict depends on that, each timed in CPython (table in [bench/METHOD.md](../bench/METHOD.md)): hangproof was right and recheck wrong on 6 (for example `^(\d|\w)+$` is linear in Python because the two alternatives are merged into one class, and `^(?:\u212ab|kb)+$` under IGNORECASE hangs because Python folds the Kelvin sign into `k`), recheck gave no verdict on 4 (possessive quantifiers and atomic groups, which JavaScript lacks), both were right on 3, and recheck was right where hangproof was wrong on none. Across the published-vulnerable rows of both datasets where the two tools disagree, hangproof was right for CPython on 18 and recheck on 3 (1 both wrong). Results: [bench/python_only.json](../bench/python_only.json).

**Its own claims.** All 268 times hangproof printed HANGS (development and held-out), the bench's independent re-measurement confirmed the hang.

**Real releases.** `python3 -m bench.scan_known` downloads 31 old PyPI releases that shipped a published ReDoS regex and runs `hangproof scan` on the unpacked source. It found the advisory regex at its exact file and line in 24, proved all 24 hangs with a measured run, and produced a verified fix for 9. The 7 misses are regexes the scanner cannot see as a literal `re` call (lexer token tables, wrapper functions); the scanner does not follow values across functions, by design. Results: [bench/scan_known.json](../bench/scan_known.json).

**The maintainers' patch, or a fix that keeps the meaning.** For the 17 of those advisories whose patch replaced the regex with another regex, `python3 -m bench.patch_vs_fix` compares the published patch and hangproof's fix with the original on the same generated strings. 14 of 17 published patches changed what the regex matches (sometimes on purpose: nltk's patch, for example, escapes a dot that was meant to be literal). hangproof verified a fix for 7 of the 17 (4 of them among the 14 whose patch changed the meaning); on strings it had never seen, 0 of those 7 changed a single result, and all ran the original attack in under 10 ms. Results: [bench/patch_vs_fix.json](../bench/patch_vs_fix.json).

## Edge cases, named and tested

Every item below is a test you can find by its name. Every `re` call on an attack string inside the tests runs in a child process that is killed after 10 s, and timing tests compare growth between two input sizes on the best of three runs, so a slow or busy laptop cannot hang the suite. Every time that decides a verdict is CPU time, so load does not change a verdict; only an attack whose run lands right at the 1 s line can flip between proven and not proven from one run to the next, and the bench reports such rows as borderline.

- **Exponential structures:** nested repeats `(a+)+`, duplicate alternatives `(a|a)*` (which CPython rewrites to `a(?:|)` before matching), overlapping alternatives of different lengths, `(\w+\s?)*`; attacks are checked to make `re` fail, and to really hang it (`ExponentialTest`).
- **Polynomial structures and their degree:** `\s+$` under `re.search`, chains like `.*a.*b.*c` and `a*a*a*`, `\d+\d+`, the steepest of several chains (`PolynomialTest`).
- **The call mode:** the same pattern is safe under `match` and exponential under `fullmatch`; `search` adds a degree (`ModeTest`, `SearchLeadTest`). The Stack Overflow 2016 regex is quadratic only under `search`, and only after a non-space character, which the attack includes.
- **Branch order:** CPython tries alternatives in order, so a later branch that matches does not stop an earlier one from backtracking (`a(?:a+){2}b|a`), and a branch that cannot start does not hide a pump in another (`BranchPriorityAndReachTest`).
- **What CPython really compiles:** `(\d|\w)+` is merged into one class and is safe in Python (measured), unlike in JavaScript (`SafeTest`).
- **Possessive quantifiers and atomic groups** (Python 3.11+) remove backtracking inside them, but not the restarts of `re.search`, and a loop inside them still costs a pass per start (`PossessiveAndAtomicTest`, `BranchPriorityAndReachTest`, `LookaheadAndCycleChoiceTest`).
- **Assertions and lookarounds:** `^`, `$`, `\Z` and `\b` with and without MULTILINE; lookaheads and fixed-width lookbehinds evaluated exactly when an attack is checked, and attack prefixes that satisfy a lookbehind (`AssertionTest`, `LookaroundTest`, `LookaroundEvaluationTest`, `AttackShapeAndWorkLimitTest`).
- **Flags:** IGNORECASE including Unicode folds (the Kelvin sign folds into `k`, but not under ASCII), DOTALL, MULTILINE, VERBOSE, inline flags (`FlagsTest`).
- **Unicode:** Arabic-Indic digits match `\d` unless ASCII is set, accented letters match `\w`, astral-plane characters (`UnicodeTest`).
- **Hostile input to the tool itself:** the empty pattern (valid, safe), whitespace and NUL bytes from stdin kept exactly, a pattern starting with `-`, invalid UTF-8 on stdin or argv, patterns over the size limit, a 99,999-character literal, groups nested 300 deep (refused with a reason, not a crash), `a*` repeated 300 times, large repeat bounds such as `{1,1000}`, a named pipe or binary file inside a scanned folder, regexes pasted with their source notation (`/^(a+)+$/`, `r'...'`, doubled backslashes) (`CommandLineUsageTest`, `CommandLineVerdictTest`, `BudgetTest`, `BoundedRepeatTest`, `SourceNotationTest`, `tests/test_scan.py`).
- **Blow-ups that grow with the pattern, not the input:** Russ Cox's `a?` repeated 25 times then `a` 25 times hangs on a single 25-character input; hangproof finds that fixed attack and measures it (`FiniteBlowupTest`).
- **The tool never hangs itself:** Russ Cox's `(a?){25}a{25}` finishes the whole check, proof and fix search, within its deadlines and says what it could not do (`tests/test_fix.py`, `tests/test_prove.py`).
- **The same static verdict on any machine:** the analysis budget counts units of real work, not seconds (`DeterminismTest`).
- **Invalid regexes** are answered by `re.compile` itself, with the position: unbalanced parentheses, reversed ranges, nothing to repeat, variable-width lookbehind, bytes patterns, the LOCALE flag on a str pattern (`InvalidPatternTest`).
- **Real regexes as regressions:** 14 real regexes that an earlier version missed or attacked too weakly (9 from published advisories, 5 from CPython, Django, Markdown, requests and a published fix), each with its source (`BenchRegressionTest`), and every false verdict the fuzzer below ever found (`FoundByFuzzingTest`).
- **Fixes:** every rewrite rule has positive and negative cases, including patterns where no rewrite keeps the meaning and the tool must say so with a counterexample; rewrites never reach inside a lookaround body by sampling alone (`tests/test_fix.py`).
- **The live demo's server:** input limits, plain-sentence errors, the rate limit, and the per-check deadline (`tests/test_web.py`).

## Testing the tester

- **Differential fuzzing** (`python3 -m bench.fuzz`): random patterns with lookarounds, atomic groups, possessive repeats, guarded word lists and nested bounded repeats. Every pattern called safe is attacked with generic attacks (up to 100,000 characters), and each one the analysis missed is checked again through the default `check`, measured sweep included; every verified fix is re-checked against the original on a fresh, larger sample. Each run's false verdicts were fixed at the root and kept as regression tests (`FoundByFuzzingTest`). The latest full run, at commit 6cc09ab (before 2c637f0 changed how attacks are chosen behind a lookahead) (5,000 patterns, 1,897,618 attacks on the 3,296 called safe, 14,374,827 fresh strings for 292 verified fixes) found no crash, no nondeterminism and no wrong fix; the analysis alone called 3 hanging patterns safe, and the default check, with its measured sweep, proved all 3 hang. Hand-written hostile inputs from internal reviewers found more misses of this kind; each is a regression test too. Results: `bench/fuzz.json`.
- **Mutation testing** (`python3 -m bench.mutation`): the source is changed one operator or constant at a time and the fast tests must catch it. The latest sample of 300 mutants scored 0.843 (253 killed); the surviving mutants that point at untested lines are listed in `bench/mutation.json`, and earlier samples' survivors each got a test that kills them. Results: `bench/mutation.json` (this sample was taken at commit 74204ee; the tool's code has changed since, so the score is that commit's).

## How AI tools were used

Built by AI agents (Claude) run by Touko Ursin, during the event window (18 to 21 December 2026). Agents wrote the code, the tests and the dataset collection under a written design contract (module boundaries, the result model, and the rule that no verdict is printed without a measurement). Separate agents, which had not written the code, acted as hostile testers: they fact-checked the README and this page against the code, the tests and the cited sources, typed 30 regexes a real user would paste into the live demo, and wrote the fuzzer and mutation tester above. Every regex in `data/` was copied from its cited source, and `python3 -m bench.verify_sources` re-fetches every source and finds it there (all 423 development rows verbatim; 71 of the 80 held-out rows verbatim and the other 9 after undoing string-literal escaping or joining adjacent string pieces, as documented in `bench/METHOD.md`).
