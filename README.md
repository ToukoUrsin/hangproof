# hangproof

**Can this regular expression hang your Python service? hangproof answers with a measurement, not a warning, and then writes a fix that it tests.**

Live demo: **https://hk-codeolympics-com-winte.fly.dev** · Discipline: **Precision** · Python 3.11 to 3.15, standard library only, zero dependencies

Unlike the tools it is benchmarked against below, it proves each hang by timing CPython's own `re` on the attack it built, follows CPython's semantics where they differ from JavaScript's ([the Python-only study](bench/METHOD.md)), and checks every rewrite it suggests before showing it.

```
git clone https://github.com/ToukoUrsin/hangproof && cd hangproof
python3 -m hangproof check '^(\w+\s?)*$' --mode fullmatch
```

Real output (exit code 1 means a measured hang, 4 a static finding not yet proven; `--json` for machines):

```
HANGS: re.fullmatch took 1.15 s on a 23-character input (exponential); severe: under 1,000 characters of input are enough
pattern  P = r'^(\w+\s?)*$'
attack   re.fullmatch(P, '_' + 'a' * 21 + '!')
where    (\w+\s?)*
curve        chars        time
               ...  (13 shorter inputs not shown)
                16       10 ms
                17       19 ms
                18       39 ms
                19       74 ms
                20      143 ms
                21      272 ms
                22      580 ms
                23      1.15 s  <- hang
growth   x2.0 per +1 chars
fix      P = r'^(?>(\w+\s?))*$'
         1. atomic group: (\w+\s?)* -> (?>(\w+\s?))*
         evidence: the attack now runs in 0.05 ms; same result as the original on all 5,000 test strings
         drop-in for: re.search, re.match, re.fullmatch, finditer/findall/sub/split, a search from a later pos
         residual worst case: safe
```

- **It proves what it claims.** On 191 regexes from published ReDoS advisories it proved a hang with a measured run on 184 (recheck's attacks, replayed in Python, on 170), and all 268 times it printed HANGS in the bench, an independent re-measurement confirmed the hang.
- **It finds them in real code.** On 31 old PyPI releases that shipped a published ReDoS regex, `scan` found the advisory regex at its exact file and line in 24 and proved all 24 hangs.
- **Its fixes keep the meaning.** Of 17 published patches that replaced the regex, 14 changed what it matches; hangproof verified a fix for 11 of those advisories, and none of the 11 changed a single result on strings it had never seen.

Or try it in a browser, nothing to install: **https://hk-codeolympics-com-winte.fly.dev**

## The outages that motivate it

At 13:42 UTC on 2 July 2019 an engineer on Cloudflare's firewall team deployed a minor change to the rules for XSS detection. One regular expression in it exhausted every CPU core that handles HTTP traffic on Cloudflare's network, worldwide, and the service went down for 27 minutes ([post-mortem](https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/)). Three years earlier a post with roughly 20,000 consecutive whitespace characters on one comment line took Stack Overflow down for 34 minutes the same way ([post-mortem](https://stackstatus.tumblr.com/post/147710624694/outage-postmortem-july-20-2016)).

```
python3 -m hangproof demo cloudflare      # also: demo stackoverflow
```

Real output, also in [docs/demo-cloudflare.txt](docs/demo-cloudflare.txt). 384 double quotes and an exclamation mark keep `re.search` busy for seconds (3.37 s in this run; the exact time depends on the machine), and the time grows polynomially (static degree 4). The best rewrite hangproof found means the same and defuses this attack, but its prover still finds a hang at 65,537 characters, so it is shown as a partial, never as a fix. Input lengths and times depend on the machine's CPU; this run was made on a 2 vCPU Linux sandbox:

```
Cloudflare WAF rule, 2 July 2019: it exhausted every CPU core that handles HTTP/HTTPS traffic on Cloudflare's network worldwide, and the service went down for 27 minutes. https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/
HANGS: re.search took 3.37 s on a 385-character input (polynomial, degree 4); severe: under 1,000 characters of input are enough
pattern  P = r'''(?:(?:\"|'|\]|\}|\\|\d|(?:nan|infinity|true|false|null|undefined|symbol|math)|\`|\-|\+)+[)]*;?((?:\s|-|~|!|{}|\|\||\+)*.*(?:.*=.*)))'''
attack   re.search(P, '"' * 384 + '!')
where    re.search retrying at every start position, then (?:"|'|\]|\}|\\|\d|nan|infinity|true|false|null|undefined|symbol|math|`|\-|\+)+ then .* then .*
curve        chars        time
               ...  (2 shorter inputs not shown)
                 5     0.02 ms
                 9     0.06 ms
                17     0.16 ms
                33     0.77 ms
                65        6 ms
               129       62 ms
               257      749 ms
               385      3.37 s  <- hang
growth   ~n^3.7
partial  Partial rewrite: still hangs at 65,537 chars; it defuses the attack above, but it is not a fix
         not a fix, do not copy: r'''(?<!["'\]\}\\\d`\-\+])(?:["'\]\}\\\d]|(?:nan|infinity|true|false|null|undefined|symbol|math)|[`\-\+])++\)*+;?+((?:[\s\-\~!]|\{\}|\|\||\+)*+.*=.*+)'''
         1. single-character alternatives: "|'|\]|\}|\\|\d -> ["'\]\}\\\d]
         2. single-character alternatives: `|\-|\+ -> [`\-\+]
         3. single-character alternatives: \s|\-|\~|! -> [\s\-\~!]
         4. adjacent repeats: .*.* -> .*
         ... 6 more steps (--json has every step)
         residual worst case: static: polynomial, degree 2; the rewrite still runs its attack for over 0.5 s at 50,000 chars, no growth fitted: defuses this attack, still not linear
```

## What it does

`python3 -m hangproof check PATTERN` decides whether `re.search` (or `--mode match|fullmatch`) can backtrack catastrophically on some input, and:

1. **Finds the attack.** It analyses the pattern *as CPython's own parser compiles it* (`re._parser`), builds the backtracking automaton and looks for exponential (EDA) and polynomial (IDA, degree k) ambiguity, then constructs a prefix, a pump and a suffix that force the engine to try every path.
2. **Measures "safe" too.** When the analysis finds nothing, a SAFE verdict still has to survive a bounded sweep of generic attacks (runs of each character class the pattern tells apart, word-plus-separator units, pairs, a lead character before a run, up to 100,000 characters) timed in the real engine. A hang the analysis missed is then reported as proven, with a note that the sweep found it.
3. **Proves it.** It runs the attack in a separate Python process against the real `re` module, growing the input until a run takes longer than the budget (1 s by default), and prints the measured curve and a reproduction you can paste into a Python prompt. **It never says "hangs" without a measured run.**
4. **Tests the fix.** It rewrites the pattern with rules that keep its meaning by construction, each with its proof in the rule's docstring: single-character alternatives merged into one class, nested and duplicate repeats collapsed, a guard on where `re.search` may start, a lazy scan stopped at its first delimiter, possessive quantifiers (Python 3.11+), and all of these combined. Only then does it try atomic groups, which keep the meaning in one proven shape and otherwise only as far as testing shows; their steps say "tested, not proven". Every candidate is then checked in a child process: the attack that hung must now run in under 10 ms of CPU time; the old and new patterns must give the same result (match, span and group spans) on at least 2,000 generated strings, three times as many for a tested-only step, and the fix records which other ways of calling it (another mode, findall or sub, a search from a later position) it holds for; and the rewrite must not hang either: the prover, attacking what a fresh analysis still finds in it, must reach its 100,000-character cap without a run past 1 s. A rewrite that passes all three is the fix, shown with the worst case left in it. One that means the same and defuses the attack but still hangs on a longer input is shown as a partial, never as the fix (the Cloudflare regex's best rewrite is one); one that changes the meaning is shown as a rejected candidate with its counterexample. On the development set it found a fix for 71 of the 184 advisory regexes it proved hang.

`python3 -m hangproof scan PATH` finds every regex passed as a literal to an `re` function in a Python codebase (it reads the source with `ast` and never imports it), works out how each one is called, checks it, and measures the ones it flags. `--diff` turns the verified fixes into a patch.

## Fix a codebase: `scan --diff`

`python3 -m hangproof scan PATH --diff` prints a unified diff that replaces each proven-hanging regex literal with its verified rewrite, in the literal's own quoting style; apply it with `git apply`. It never edits files, and it leaves alone every site it cannot rewrite exactly (concatenated or f-string literals, patterns passed through a name, sites called in more than one mode), saying why on stderr. On configobj 5.0.8, the release with CVE-2023-26112, the hunk for the advisory's regex is:

```
--- a/src/configobj/validate.py
+++ b/src/configobj/validate.py
@@ -541,7 +541,7 @@
     """
 
     # this regex does the initial parsing of the checks
-    _func_re = re.compile(r'(.+?)\((.*)\)', re.DOTALL)
+    _func_re = re.compile(r'(.[^\(]*+)\((.*)\)', re.DOTALL)
 
     # this regex takes apart keyword arguments
     _key_arg = re.compile(r'^([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(.*)$',  re.DOTALL)
```

## Run the tests (Precision)

```
python3 -m unittest discover -s tests     # the full suite: the test command
python3 -m unittest tests.quick           # the quick tier, under a minute
```

The full suite is one command, standard library only: about 775 tests in about eight and a half minutes on 2 vCPU. The quick tier is the same suite without the slow tests listed in `tests/quick.py` (they prove real hangs by timing CPython's `re`, wait out the tool's own deadlines, or load the machine on purpose): about 650 tests from every test module in under a minute, and the tier `bench/mutation.py` runs against each mutant. The quick tier passes on CPython 3.11, 3.12, 3.13, 3.14 and 3.15, and the full suite on 3.12 ([docs/PYTHON_VERSIONS.md](docs/PYTHON_VERSIONS.md)). hangproof reads CPython's private regex parser, so it checks that parser's shape when it is imported and refuses to run, naming the Python version, if the shape differs. Exit codes of the CLI: 0 safe, 1 hangs (proven by a measured run), 2 usage error or invalid pattern, 3 not fully analysed, 4 can hang (a static finding no measured run has proven).

## Edge cases, named and tested

Every item below is a test you can find by its name. Every `re` call on an attack string inside the tests runs in a child process that is killed after 10 s, and timing tests compare growth between two input sizes on the best of three runs, so a slow or busy laptop neither hangs the suite nor makes it flaky.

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
- **The same verdict on any machine:** the analysis budget counts units of real work, not seconds (`DeterminismTest`).
- **Invalid regexes** are answered by `re.compile` itself, with the position: unbalanced parentheses, reversed ranges, nothing to repeat, variable-width lookbehind, bytes patterns, the LOCALE flag on a str pattern (`InvalidPatternTest`).
- **Real regexes as regressions:** 14 real regexes that an earlier version missed or attacked too weakly (9 from published advisories, 5 from CPython, Django, Markdown, requests and a published fix), each with its source (`BenchRegressionTest`), and every false verdict the fuzzer below ever found (`FoundByFuzzingTest`).
- **Fixes:** every rewrite rule has positive and negative cases, including patterns where no rewrite keeps the meaning and the tool must say so with a counterexample; rewrites never reach inside a lookaround body by sampling alone (`tests/test_fix.py`).
- **The live demo's server:** input limits, plain-sentence errors, the rate limit, and the per-check deadline (`tests/test_web.py`).

## Testing the tester

- **Differential fuzzing** (`python3 -m bench.fuzz`): random patterns with lookarounds, atomic groups, possessive repeats, guarded word lists and nested bounded repeats. Every pattern called safe is attacked with generic attacks (up to 100,000 characters), and each one the analysis missed is checked again through the default `check`, measured sweep included; every verified fix is re-checked against the original on a fresh, larger sample. Each run's false verdicts were fixed at the root and kept as regression tests (`FoundByFuzzingTest`). The latest full run on the current code (5,000 patterns, 1,897,792 attacks on the 3,297 called safe, 27,103,810 fresh strings for 552 verified fixes) found no crash, no nondeterminism and no wrong fix; the analysis alone called 4 hanging patterns safe, and the default check, with its measured sweep, proved all 4 hang. Hand-written hostile inputs from internal reviewers found more misses of this kind; each is a regression test too. Results: `bench/fuzz.json`.
- **Mutation testing** (`python3 -m bench.mutation`): the source is changed one operator or constant at a time and the fast tests must catch it. The latest sample of 300 mutants scored 0.8 (240 killed); the surviving mutants that point at untested lines are listed in `bench/mutation.json`, and earlier samples' survivors each got a test that kills them. Results: `bench/mutation.json`.

## What it does not handle

- **Backreferences and conditionals** (`\1`, `(?(1)a|b)`) are not analysed, so a pattern containing them is never called safe. A hang elsewhere in the pattern is still found and reported as usual (HANGS, exit 1, when a measured run proves it), with the construct listed as not analysed; otherwise the verdict is "not fully analysed" (exit 3).
- **Lookarounds whose body contains an atomic group, a backreference or a very large repeat** are assumed to pass; the output says so in a note.
- **Large bounded repeats** (e.g. `{1,1000}`) are analysed as unbounded, with a note; the measured proof still runs the real pattern.
- **The static degree is an upper bound.** The proof measures the real growth; some pumps are reported as "unconfirmed" when no attack makes the whole match fail, and they are never used to call a pattern safe.
- **Nesting deeper than 200 groups** is refused as not analysed (Python's own recursion limit is near 1,000 frames).
- **Proof times are CPU times:** the CPU seconds CPython's re spent on the attack in a separate child process, so a busy machine does not inflate them or change a verdict. The analysis' own 10 s safety net also counts CPU time. The fix search's limits are on CPU time and counted work, so its decisions do not depend on load either.
- **Analysis budget.** A pattern whose analysis runs out of its work budget is reported as not fully analysed, never as safe.
- **A fix can leave a slower worst case.** For some patterns (a literal followed by `.*` under `re.search`, for example) the rewrite rules find nothing that makes Python's backtracking engine linear; hangproof then shows the best verified rewrite and the residual it measured, or says that no verified rewrite exists. The fix search stops after a fixed amount of work (150,000 test-string runs), or at a 60 s safety net on a very slow machine, and says which.
- **`scan` reads literal patterns at `re` call sites only:** a pattern built at run time, passed through a wrapper function or stored in a lexer's token table is not seen.
- **Platforms.** It uses only portable standard-library calls (processes, threads and queues; no `select`). The full suite passes on Linux (CPython 3.12); it has not been run on Windows, where the CPU-time limit on a runaway match falls back to a wall-clock kill. It models CPython's `re`; the third-party `regex` module, PyPy and other engines behave differently.

## Measured against other tools

The table numbers come from `bench/numbers.json`, written by `bash bench/run.sh` (it installs the two comparison tools into `bench/_work/` only; hangproof itself needs nothing); the real-release numbers come from `bench/scan_known.json` and `bench/patch_vs_fix.json`. `python3 -m bench.readme_numbers` prints every number below. Without pip or npm, `python3 -m bench.spot_check` re-runs hangproof on a seeded sample of 20 advisory rows (`--heldout` adds the 40 held-out advisory rows) and compares each verdict with `bench/numbers.json`, separating run-to-run noise from real differences; the default sample takes about 35 s on a 4-core Mac. Method, noise and failure cases: [bench/METHOD.md](bench/METHOD.md).

**The question each tool answers:** given a regex and the way the code calls it, can some input make CPython's `re` take more than 1 second? A tool's attack counts only if the bench, timing it again in a separate process, sees `re` pass 1 second on at most 100,000 characters.

**Development set** (`data/regexes.json`): 413 real regexes that compile in Python, each copied from its cited source. 191 come from published ReDoS advisories; the rest are published fixes and regexes from popular Python projects.

| tool | recall on advisory regexes | precision vs advisory labels | advisory regexes with a measured hang | median seconds per regex |
|---|---|---|---|---|
| **hangproof** | 0.969 | 0.749 | 184 | 0.0042 |
| recheck 4.6.2 | 0.942 | 0.783 | 170 | 0.0204 |
| regexploit 1.0.0 | 0.209 | 0.909 | 39 | 0.0003 |
| safe-regex rule (star height) | 0.482 | 0.487 | 0 | 0.0001 |

- hangproof proved a hang on **184 of 191** advisory regexes; replaying recheck's attacks in Python gave 170. Paired bootstrap of the difference: +0.073 of the 191 (95% CI 0.037 to 0.11). The static recall difference is +0.026 (95% CI 0.005 to 0.052). Between two runs of the bench, up to 5 attacks per tool that land near the 1 s line at the 100,000-character cap can flip; `bench/METHOD.md` lists them as run-to-run noise.
- Precision against the published labels looks low for hangproof and recheck because the labels are not the truth for Python: 49 of the regexes labelled safe (23 of 88 published fixes and 26 of 134 regexes from popular Python projects) measurably hang CPython's `re` under the call mode recorded for them. On the development set, against measured hangs, hangproof's static verdict has recall 1.000 and precision 0.943. Those 49 are counted but not named in this public repository: they may be unreported problems in current releases.

**Held-out set** (`data/heldout.json`): 80 regexes, 40 from advisories published 2024 to 2026, collected and labelled by a separate agent that never saw hangproof. It was committed at 05:46 UTC on 19 December (commit e3905fd), before hangproof's engine was first committed at 06:52 UTC (e1baeb0). It has since been scored on three versions of hangproof: static recall 0.850, then 0.900, then 0.925, against recheck's 0.825. Only the first, 0.850, is a clean held-out score: the later versions were built after the earlier held-out results had been seen, so read them as development numbers. What the repository can prove is narrower: no held-out regex or id appears in hangproof's source or its tests (`HeldOutNotInCodeTest`). The table shows the latest version.

| tool | recall on advisory regexes | precision vs advisory labels | advisory regexes with a measured hang | median seconds per regex |
|---|---|---|---|---|
| **hangproof** | 0.925 | 1.000 | 35 | 0.0022 |
| recheck 4.6.2 | 0.825 | 1.000 | 32 | 0.0049 |
| regexploit 1.0.0 | 0.250 | 1.000 | 3 | 0.0002 |
| safe-regex rule (star height) | 0.375 | 0.625 | 0 | 0.0001 |

On the held-out set hangproof's static recall is 0.925 against recheck's 0.825 (difference +0.1, 95% CI 0.025 to 0.2) and it proves 35 hangs against 32 (95% CI -0.025 to 0.2, not clear with 40 regexes). Earlier versions of hangproof scored 0.850 and 0.900 here, so treat the held-out difference as small. regexploit, the tool a Python user would `pip install`, proves 3 of 40.

**Where Python is not JavaScript.** recheck reasons with JavaScript's semantics; CPython compiles some patterns differently. `python3 -m bench.python_only` runs 13 constructs whose verdict depends on that, each timed in CPython (table in [bench/METHOD.md](bench/METHOD.md)): hangproof was right and recheck wrong on 6 (for example `^(\d|\w)+$` is linear in Python because the two alternatives are merged into one class, and `^(?:\u212ab|kb)+$` under IGNORECASE hangs because Python folds the Kelvin sign into `k`), recheck gave no verdict on 4 (possessive quantifiers and atomic groups, which JavaScript lacks), both were right on 3, and recheck was right where hangproof was wrong on none. Across the published-vulnerable rows of both datasets where the two tools disagree, hangproof was right for CPython on 18 and recheck on 2 (1 both wrong). Results: [bench/python_only.json](bench/python_only.json).

**Its own claims.** All 268 times hangproof printed HANGS (development and held-out), the bench's independent re-measurement confirmed the hang.

**Real releases.** `python3 -m bench.scan_known` downloads 31 old PyPI releases that shipped a published ReDoS regex and runs `hangproof scan` on the unpacked source. It found the advisory regex at its exact file and line in 24, proved all 24 hangs with a measured run, and produced a verified fix for 15. The 7 misses are regexes the scanner cannot see as a literal `re` call (lexer token tables, wrapper functions); the scanner does not follow values across functions, by design. Results: [bench/scan_known.json](bench/scan_known.json).

**The maintainers' patch, or a fix that keeps the meaning.** For the 17 of those advisories whose patch replaced the regex with another regex, `python3 -m bench.patch_vs_fix` compares the published patch and hangproof's fix with the original on the same generated strings. 14 of 17 published patches changed what the regex matches (sometimes on purpose: nltk's patch, for example, escapes a dot that was meant to be literal). hangproof verified a fix for 11 of them; on strings it had never seen, 0 of those 11 changed a single result, and all ran the original attack in under 10 ms. Results: [bench/patch_vs_fix.json](bench/patch_vs_fix.json).

## How it works, and why

A step-by-step walk through two real analyses, with every intermediate value printed by the real functions, is in [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md) (`python3 docs/walkthrough.py` reprints it).

```
pattern ─► syntax ─► nfa ─► ambiguity ─► prove ─► fix/ ─► report
           CPython's  position  EDA / IDA   child-process  rewrite, verify,  text / JSON / diff
           own parser automaton pumps,      timing of re   re-analyse
                                attacks
```

- **Analyse what CPython runs, not what you typed.** `syntax.py` parses with `re._parser`, the parser `re.compile` itself uses. It rewrites patterns before matching: `(a|a)*` becomes `a(?:|)` inside the loop, and `(\d|\w)+` becomes the single class `[\d\w]+`. A tool that reads the pattern text, or that follows JavaScript's semantics, gets these cases wrong in both directions: the first hangs Python in seconds on under 30 characters, the second is linear in Python. Relying on a private module is a deliberate trade: it is the only exact source of truth, it has had its current name since 3.11 (it was `sre_parse` before), and the test suite pins the behaviour we rely on.
- **Find the attack, not just a smell.** `nfa.py` builds a position automaton whose edges count distinct parse paths; `views.py`, `attacks.py` and `ambiguity.py` look for the two structures that make a backtracking engine blow up (Weideman et al., 2016): two different loops through the same state on the same word (exponential, EDA) and a chain of k loops that can trade characters (polynomial of degree k, IDA). They then build a prefix that reaches the loop (satisfying any lookbehind on the way), the pump, and a suffix that makes the overall match fail so the engine has to try every path. Each candidate attack is re-simulated with the assertions and lookarounds evaluated exactly (except the lookarounds listed under limits) before it is reported.
- **The call mode changes the answer.** `re.search` retries from every start position, `re.match` and `re.fullmatch` do not, and `match` stops at the first accepting state while `fullmatch` cannot. CPython also tries alternatives in order. The same pattern can be linear under one mode and exponential under another, so every verdict names its mode, and `scan` works out the mode from the call site.
- **The same answer on every machine.** The analysis budget counts units of real work (edges examined, states built, characters simulated), not seconds, so a slow laptop gets the same verdict as a fast one; a 10-second safety net, which also counts CPU time, is reported separately if it ever fires.
- **Measure before claiming, and never hang.** `prove.py` runs the attack in a separate interpreter (`python -I`) read through a thread and a queue, and kills it at a hard per-run limit, so a runaway match can never hang hangproof itself. It grows the input (pump by pump for exponential, doubling for polynomial, bisecting back when a run overshoots) until a completed run passes the budget, and fits the growth from the measured times. The whole proof stops after 60 s and the fix search after a fixed amount of work (with a 60 s wall-clock safety net); the report says when a limit cut something short.
- **A fix is a claim too.** `fix/` first tries rewrites that preserve meaning by construction (each rule's docstring holds the argument) and an atomic group last, never inside a lookaround, then checks every candidate anyway: the attack must now run in under 10 ms, and the original and the rewrite must agree on match, span and group spans for thousands of generated strings (seeded, so reproducible). A rewrite that disagrees is shown as a rejected candidate with the shortest counterexample, never as a fix. The rewrite is analysed again and the remaining worst case is reported.

## How AI tools were used

Built by AI agents (Claude) run by Touko Ursin, during the event window (18 to 21 December 2026). Agents wrote the code, the tests and the dataset collection under a written design contract (module boundaries, the result model, and the rule that no verdict is printed without a measurement). Separate agents, which had not written the code, acted as hostile testers: they fact-checked this README against the code, the tests and the cited sources, typed 30 regexes a real user would paste into the live demo, and wrote the fuzzer and mutation tester above. Every regex in `data/` was copied from its cited source, and `python3 -m bench.verify_sources` re-fetches every source and finds it there (all 423 development rows verbatim; 71 of the 80 held-out rows verbatim and the other 9 after undoing string-literal escaping or joining adjacent string pieces, as documented in `bench/METHOD.md`).

## Layout

```
hangproof/   the tool: syntax, nfa, paths, views, alphabet, attacks, ambiguity (analysis); prove; fix/ (rules, writer, verify); scan; diff; notation; report; api; __main__
tests/       unittest suite (one command, above)
data/        regexes.json (development set) and heldout.json, every row with its source URL
bench/       run.sh, bench.py, scan_known.py, patch_vs_fix.py, fuzz.py, mutation.py, METHOD.md and their JSON results
web/         the live demo (standard library http.server, one process group per check) and its page
docs/        DESIGN.md (the rules every output follows), WALKTHROUGH.md, the demo outputs shown above, the submission text
```

Made by Touko Ursin.
