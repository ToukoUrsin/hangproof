# hangproof

**Can this regular expression hang your Python service? hangproof answers with a measurement, not a warning, and then proves its fix.**

Live demo: **https://hk-codeolympics-com-winte.fly.dev** · Discipline: **Precision** · Python 3.11+, standard library only, zero dependencies

At 13:42 UTC on 2 July 2019 an engineer on Cloudflare's firewall team deployed a minor change to the rules for XSS detection. One regular expression in it exhausted every CPU core that handles HTTP traffic on Cloudflare's network, worldwide, and the service went down for 27 minutes ([post-mortem](https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/)). Three years earlier a post with roughly 20,000 consecutive whitespace characters on one comment line took Stack Overflow down for 34 minutes the same way ([post-mortem](https://stackstatus.tumblr.com/post/147710624694/outage-postmortem-july-20-2016)).

```
git clone https://github.com/ToukoUrsin/hangproof && cd hangproof
python3 -m hangproof demo cloudflare
```

Real output (also in [docs/demo-cloudflare.txt](docs/demo-cloudflare.txt)): 193 dashes keep `re.search` busy for over 3 seconds, the time grows as about n⁴, and the fix is checked before it is shown.

```
Cloudflare WAF rule, 2 July 2019: it exhausted every CPU core that handles HTTP/HTTPS traffic on Cloudflare's network worldwide, and the service went down for 27 minutes. https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/
HANGS: re.search took 3.30 s on a 193-character input (polynomial, degree 4)
pattern  P = r'''(?:(?:\"|'|\]|\}|\\|\d|(?:nan|infinity|true|false|null|undefined|symbol|math)|\`|\-|\+)+[)]*;?((?:\s|-|~|!|{}|\|\||\+)*.*(?:.*=.*)))'''
attack   re.search(P, '-' + '-' * 192)
where    (?:"|'|\]|\}|\\|\d|nan|infinity|true|false|null|undefined|symbol|math|`|\-|\+)+ then (?:\s|\-|\~|!|\{\}|\|\||\+)* then .* then .*
curve        chars        time
               ...  (1 shorter inputs not shown)
                 3   < 0.01 ms
                 5   < 0.01 ms
                 9     0.02 ms
                17     0.14 ms
                33        1 ms
                65       24 ms
               129      523 ms
               193      3.30 s  <- hang
growth   ~n^4.3
fix      P = r'''(?<!["'\]\}\\\d`\-\+])(?:"|'|\]|\}|\\|\d|(?:nan|infinity|true|false|null|undefined|symbol|math)|`|\-|\+)++\)*+;?+((?:\s|\-|\~|!|\{\}|\|\||\+)*+.*=.*+)'''
         1. collapsed: .*.*
         2. search starts only where a run of the leading repeat begins: (?<!["'\]\}\\\d`\-\+]) b...
         3. possessive: (?:"|'|\]|\}|\\|\d|(?:nan|infinity|true|false|null|undefined|symbol|math)...
         evidence: the attack now runs in 0.01 ms; same result as the original on all 5,975 test strings
         residual worst case: polynomial, degree 2 (the rewrite still runs its attack for over 0.5 s at 50,000 chars): defuses this attack, still not linear
```

Your own pattern (exit code 1 means it can hang; `--json` for machines):

```
$ python3 -m hangproof check '^(\w+\s?)*

## What it does

`python3 -m hangproof check PATTERN` decides whether `re.search` (or `--mode match|fullmatch`) can backtrack catastrophically on some input, and:

1. **Finds the attack.** It analyses the pattern *as CPython's own parser compiles it* (`re._parser`), builds the backtracking automaton and looks for exponential (EDA) and polynomial (IDA, degree k) ambiguity, then constructs the prefix, pump and suffix that force the engine to try every path.
2. **Proves it.** It runs the attack in a child process against the real `re` module, growing the input until a run takes longer than the budget (1 s by default), and prints the measured curve and a one-line reproduction you can paste into a Python prompt. **It never says "hangs" without a measured run.**
3. **Proves the fix.** It rewrites the pattern with meaning-preserving rules (possessive quantifiers and atomic groups from Python 3.11, collapsed nested repeats, a search-start guard) and accepts a rewrite only when the attack now runs in under 10 ms **and** the old and new patterns agree (match, span and group spans) on thousands of generated strings. It then re-analyses the rewrite and tells you what worst case is left.

`python3 -m hangproof scan PATH` finds every regex in a Python codebase (via `ast`, never by importing it), works out how each one is called, and checks it.

## Run the tests (Precision)

```
python3 -m unittest discover -s tests
```

One command, standard library only, about a minute. Exit codes of the CLI: 0 safe, 1 can hang, 2 usage error or invalid pattern, 3 not fully analysed.



## Edge cases, named and tested

`python3 -m unittest discover -s tests` runs 336+ tests in about a minute; every claim below is a test you can find by its name. Timing tests compare growth between two input sizes (best of three runs), so a slow or busy laptop does not make them flaky.

- **Exponential structures:** nested repeats `(a+)+`, duplicate alternatives `(a|a)*` (which CPython rewrites to `a(?:|)` before matching), overlapping alternatives of different lengths, `(\w+\s?)*`; each attack is checked to make `re` fail, and to really hang it (`ExponentialTest`).
- **Polynomial structures and their degree:** `\s+# hangproof

**Can this regular expression hang your Python service? hangproof answers with a measurement, not a warning, and then proves its fix.**

Live demo: **https://hk-codeolympics-com-winte.fly.dev** · Discipline: **Precision** · Python 3.11+, standard library only, zero dependencies

At 13:42 UTC on 2 July 2019 an engineer on Cloudflare's firewall team deployed a minor change to the rules for XSS detection. One regular expression in it exhausted every CPU core that handles HTTP traffic on Cloudflare's network, worldwide, and the service went down for 27 minutes ([post-mortem](https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/)). Three years earlier a post with roughly 20,000 consecutive whitespace characters on one comment line took Stack Overflow down for 34 minutes the same way ([post-mortem](https://stackstatus.tumblr.com/post/147710624694/outage-postmortem-july-20-2016)).

```
git clone https://github.com/ToukoUrsin/hangproof && cd hangproof
python3 -m hangproof demo cloudflare
```

Real output (also in [docs/demo-cloudflare.txt](docs/demo-cloudflare.txt)): 193 dashes keep `re.search` busy for over 3 seconds, the time grows as about n⁴, and the fix is checked before it is shown.

```
Cloudflare WAF rule, 2 July 2019: it exhausted every CPU core that handles HTTP/HTTPS traffic on Cloudflare's network worldwide, and the service went down for 27 minutes. https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/
HANGS: re.search took 3.30 s on a 193-character input (polynomial, degree 4)
pattern  P = r'''(?:(?:\"|'|\]|\}|\\|\d|(?:nan|infinity|true|false|null|undefined|symbol|math)|\`|\-|\+)+[)]*;?((?:\s|-|~|!|{}|\|\||\+)*.*(?:.*=.*)))'''
attack   re.search(P, '-' + '-' * 192)
where    (?:"|'|\]|\}|\\|\d|nan|infinity|true|false|null|undefined|symbol|math|`|\-|\+)+ then (?:\s|\-|\~|!|\{\}|\|\||\+)* then .* then .*
curve        chars        time
               ...  (1 shorter inputs not shown)
                 3   < 0.01 ms
                 5   < 0.01 ms
                 9     0.02 ms
                17     0.14 ms
                33        1 ms
                65       24 ms
               129      523 ms
               193      3.30 s  <- hang
growth   ~n^4.3
fix      P = r'''(?<!["'\]\}\\\d`\-\+])(?:"|'|\]|\}|\\|\d|(?:nan|infinity|true|false|null|undefined|symbol|math)|`|\-|\+)++\)*+;?+((?:\s|\-|\~|!|\{\}|\|\||\+)*+.*=.*+)'''
         1. collapsed: .*.*
         2. search starts only where a run of the leading repeat begins: (?<!["'\]\}\\\d`\-\+]) b...
         3. possessive: (?:"|'|\]|\}|\\|\d|(?:nan|infinity|true|false|null|undefined|symbol|math)...
         evidence: the attack now runs in 0.01 ms; same result as the original on all 5,975 test strings
         residual worst case: polynomial, degree 2 (the rewrite still runs its attack for over 0.5 s at 50,000 chars): defuses this attack, still not linear
```

Your own pattern (exit code 1 means it can hang; `--json` for machines):

```
$ python3 -m hangproof check '^(\w+\s?)*

## What it does

`python3 -m hangproof check PATTERN` decides whether `re.search` (or `--mode match|fullmatch`) can backtrack catastrophically on some input, and:

1. **Finds the attack.** It analyses the pattern *as CPython's own parser compiles it* (`re._parser`), builds the backtracking automaton and looks for exponential (EDA) and polynomial (IDA, degree k) ambiguity, then constructs the prefix, pump and suffix that force the engine to try every path.
2. **Proves it.** It runs the attack in a child process against the real `re` module, growing the input until a run takes longer than the budget (1 s by default), and prints the measured curve and a one-line reproduction you can paste into a Python prompt. **It never says "hangs" without a measured run.**
3. **Proves the fix.** It rewrites the pattern with meaning-preserving rules (possessive quantifiers and atomic groups from Python 3.11, collapsed nested repeats, a search-start guard) and accepts a rewrite only when the attack now runs in under 10 ms **and** the old and new patterns agree (match, span and group spans) on thousands of generated strings. It then re-analyses the rewrite and tells you what worst case is left.

`python3 -m hangproof scan PATH` finds every regex in a Python codebase (via `ast`, never by importing it), works out how each one is called, and checks it.

## Run the tests (Precision)

```
python3 -m unittest discover -s tests
```



 under `re.search`, adjacent `.*`, `\d+\d+`, the steepest of several chains (`PolynomialTest`).
- **The call mode:** the same pattern is linear under `match` and exponential under `fullmatch`; `search` adds a degree (`ModeTest`, `SearchLeadTest`). The Stack Overflow 2016 regex is quadratic only under `search`, and only after a non-space character, which the attack includes.
- **What CPython really compiles:** `(\d|\w)+` is merged into one class and is safe in Python (measured), unlike in JavaScript (`SafeTest`).
- **Possessive quantifiers and atomic groups** (Python 3.11+) remove backtracking inside them, but not the restarts of `re.search` (`PossessiveAndAtomicTest`).
- **Assertions and lookarounds:** `^ $ \A \Z \b \B` with and without MULTILINE, lookaheads and fixed-width lookbehinds evaluated exactly when an attack is checked (`AssertionTest`, `LookaroundTest`, `LookaroundEvaluationTest`).
- **Flags:** IGNORECASE including Unicode folds (the Kelvin sign folds into `k`, but not under ASCII), DOTALL, MULTILINE, VERBOSE, inline flags (`FlagsTest`).
- **Unicode:** Arabic-Indic digits match `\d` unless ASCII is set, accented letters match `\w`, astral-plane characters (`UnicodeTest`).
- **Hostile input to the tool itself:** the empty pattern (valid, safe), whitespace and NUL bytes from stdin kept exactly, a pattern starting with `-`, invalid UTF-8 on stdin or argv, patterns over the size limit, 10,000-character patterns, deeply nested groups, huge repeat bounds like `{1,100000}`, a named pipe or binary file inside a scanned folder (`CommandLineUsageTest`, `CommandLineVerdictTest`, `BudgetTest`, `BoundedRepeatTest`, `test_scan.py`).
- **Invalid regexes** are answered by `re.compile` itself, with the position: unbalanced parentheses, reversed ranges, nothing to repeat, variable-width lookbehind, bytes patterns, the LOCALE flag on a str pattern (`InvalidPatternTest`).
- **Real advisories as regressions:** 14 regexes from published advisories that an earlier version missed or attacked too weakly, each with its source (`BenchRegressionTest`).
- **Fixes:** every rewrite rule has positive and negative cases, including patterns where no meaning-preserving fix exists and the tool must say so with a counterexample (`tests/test_fix.py`).

## What it does not handle

- **Backreferences and conditionals** (`\1`, `(?(1)a|b)`) are reported as `unsupported`, and a pattern containing them is never called safe; pumps elsewhere in the pattern are still found.
- **Lookarounds whose body contains an atomic group, a backreference or a very large repeat** are assumed to pass while searching for pumps; the output says so in a note. Attack strings are still checked against them exactly.
- **Bounded repeats above 16** (e.g. `{1,1000}`) are analysed as unbounded, with a note; the measured proof still uses the real pattern.
- **Analysis budget.** A pattern whose analysis exceeds the budget is reported as not fully analysed, never as safe.
- **A fix can leave a slower worst case.** Some patterns (a literal followed by `.*` under `re.search`, for example) have no meaning-preserving rewrite that makes Python's backtracking engine linear; hangproof then shows the best verified rewrite and the residual it measured, or says no verified rewrite exists.
- **`scan` reads literal patterns only:** a pattern built at run time, passed through a wrapper function or stored in a lexer's token table is listed as skipped, with the reason.
- **CPython only.** The analysis models CPython's `re`; the third-party `regex` module, PyPy and other engines behave differently.

## Measured against other tools

Every number here comes from `bench/numbers.json`, written by `bash bench/run.sh` (it installs the two comparison tools into `bench/_work/` only; hangproof itself needs nothing). `python3 -m bench.readme_numbers` prints each number below from that file. Method, noise and failure cases: [bench/METHOD.md](bench/METHOD.md).

**The question each tool answers:** given a regex and the way the code calls it, can some input make CPython's `re` take more than 1 second? A tool's attack counts only if the bench, timing it again in a separate process, sees `re` pass 1 second on at most 100,000 characters.

**Development set** (`data/regexes.json`): 413 real regexes that compile in Python, each copied from its cited source (`python3 -m bench.verify_sources` re-fetches every source and finds every literal). 191 come from published ReDoS advisories; the rest are published fixes and regexes from popular Python projects.

| tool | recall on advisory regexes | precision vs advisory labels | advisory regexes with a measured hang | median seconds per regex |
|---|---|---|---|---|
| **hangproof** | 0.963 | 0.763 | 182 | 0.0029 |
| recheck 4.6.2 | 0.948 | 0.784 | 171 | 0.0177 |
| regexploit 1.0.0 | 0.209 | 0.909 | 39 | 0.0003 |
| safe-regex rule (star height) | 0.482 | 0.487 | 0 | 0.0001 |

- hangproof proved a hang on **182 of 191** advisory regexes; replaying recheck's attacks in Python gave 171. Paired bootstrap of the difference: +0.058 of the 191 (95% CI 0.026 to 0.094, 10,000 resamples).
- Precision against the published labels looks low for every tool because the labels are not the truth for Python: 49 of the regexes labelled safe (23 of 88 published fixes and 26 of 134 regexes from popular Python projects) measurably hang CPython's `re` under the call mode recorded for them, so a tool that flags them is right about Python and still counted wrong (many are JavaScript fixes, or quadratic only under `re.search`). Against measured hangs, hangproof's static verdict has recall 0.996 and precision 0.959.

**Held-out set** (`data/heldout.json`): 80 regexes, 40 from advisories published 2024 to 2026, collected and labelled by a separate agent that never saw hangproof, committed before hangproof first ran on them, and never used to tune it.

| tool | recall on advisory regexes | precision vs advisory labels | advisory regexes with a measured hang | median seconds per regex |
|---|---|---|---|---|
| **hangproof** | 0.850 | 1.000 | 31 | 0.0016 |
| recheck 4.6.2 | 0.825 | 1.000 | 32 | 0.0059 |
| regexploit 1.0.0 | 0.250 | 1.000 | 3 | 0.0002 |
| safe-regex rule (star height) | 0.375 | 0.625 | 0 | 0.0001 |

On the held-out set hangproof and recheck are level: both confidence intervals include zero. regexploit, the tool a Python user would `pip install`, proves 3 of 40.

**Its own claims.** Of the 261 times hangproof printed HANGS (dev and held-out), the bench's independent re-measurement confirmed 260. The one it could not confirm is listed in `numbers.json`: the bench's static pass ran out of analysis budget on it, so the bench had no attack of its own to replay.

**Real releases.** `python3 -m bench.scan_known` downloads 31 old PyPI releases that shipped a published ReDoS regex and runs `hangproof scan` on the unpacked source. It found the advisory regex at its exact file and line in 24, proved 23 of those 24 hangs with a measured run (the 24th is quadratic and reached 0.8 s at the 100,000-character cap), and produced a verified fix for 16. The 7 misses are regexes the scanner cannot see as a literal `re` call (lexer token tables, wrapper functions); the scanner does not follow values across functions, by design. Results: [bench/scan_known.json](bench/scan_known.json).

## How it works, and why

```
pattern ──► syntax.py ──► nfa.py ──► ambiguity.py ──► prove.py ──► fix.py ──► report.py
            CPython's      position    EDA / IDA        child-process  rewrite,      text / JSON
            own parser     automaton   pumps + attack   timing of re   verify, re-analyse
```

- **Analyse what CPython runs, not what you typed.** `syntax.py` parses with `re._parser`, the parser `re.compile` itself uses. It rewrites patterns before matching: `(a|a)*` becomes `a(?:|)` inside the loop, and `(\d|\w)+` becomes the single class `[\d\w]+`. A tool that reads the pattern text, or that follows JavaScript's semantics, gets these cases wrong in both directions: the first hangs Python in 3 s on 26 characters, the second is linear in Python. Relying on a private module is a deliberate trade: it is the only exact source of truth, it has been stable since 3.11 (when it was renamed from `sre_parse`), and the test suite pins the behaviour we rely on.
- **Find the attack, not just a smell.** `nfa.py` builds a position automaton whose edges count distinct parse paths. `ambiguity.py` looks for the two structures that make a backtracking engine blow up (Weideman et al., 2016): two different loops through the same state on the same word (exponential, EDA) and a chain of k loops that can trade characters (polynomial of degree k, IDA). It then builds the three parts of an attack: a prefix that reaches the loop, the pump, and a suffix that makes the overall match fail so the engine has to try every path. Each candidate attack is re-simulated with every assertion (`^ $ \b`, lookarounds) evaluated exactly before it is reported.
- **The call mode changes the answer.** `re.search` retries from every start position, `re.match` and `re.fullmatch` do not, and `match` stops at the first accepting state while `fullmatch` cannot. The same pattern can be linear under one and exponential under another, so every verdict names its mode, and `scan` works out the mode from the call site.
- **Measure before claiming.** `prove.py` runs the attack in a separate interpreter (`python -I`) and kills it at a hard deadline, so a runaway match can never hang hangproof itself. It grows the input (one pump at a time for exponential, doubling for polynomial) until a run passes the budget, and fits the growth from the measured times.
- **A fix is a claim too.** `fix.py` only applies rewrites with a stated reason to preserve meaning (each rule's docstring holds the argument), then checks it anyway: the attack must now run in under 10 ms, and the original and the rewrite must agree on match, span and group spans for thousands of generated strings (seeded, so reproducible). A rewrite that disagrees is shown as a candidate with the shortest counterexample, never as a fix. The rewrite is analysed again and the remaining worst case is reported.

## How AI tools were used

Built by AI agents (Claude) run by Touko Ursin, during the event window (18 to 21 December 2026). Agents wrote the code, the tests and the dataset collection under a written design contract (module boundaries, the result model, and the rule that no verdict is printed without a measurement). Every regex in `data/` was copied from its cited source and checked against it by `bench/verify_sources.py`, and every number in this README comes from `bench/numbers.json`, produced by `bash bench/run.sh` on the final commit.
 --mode fullmatch
HANGS: re.fullmatch took 1.16 s on a 25-character input (exponential)
pattern  P = r'^(\w+\s?)*

## What it does

`python3 -m hangproof check PATTERN` decides whether `re.search` (or `--mode match|fullmatch`) can backtrack catastrophically on some input, and:

1. **Finds the attack.** It analyses the pattern *as CPython's own parser compiles it* (`re._parser`), builds the backtracking automaton and looks for exponential (EDA) and polynomial (IDA, degree k) ambiguity, then constructs the prefix, pump and suffix that force the engine to try every path.
2. **Proves it.** It runs the attack in a child process against the real `re` module, growing the input until a run takes longer than the budget (1 s by default), and prints the measured curve and a one-line reproduction you can paste into a Python prompt. **It never says "hangs" without a measured run.**
3. **Proves the fix.** It rewrites the pattern with meaning-preserving rules (possessive quantifiers and atomic groups from Python 3.11, collapsed nested repeats, a search-start guard) and accepts a rewrite only when the attack now runs in under 10 ms **and** the old and new patterns agree (match, span and group spans) on thousands of generated strings. It then re-analyses the rewrite and tells you what worst case is left.

`python3 -m hangproof scan PATH` finds every regex in a Python codebase (via `ast`, never by importing it), works out how each one is called, and checks it.

## Run the tests (Precision)

```
python3 -m unittest discover -s tests
```

<!-- TEST_SUMMARY -->

## Edge cases, named and tested

<!-- EDGE_CASES -->

## What it does not handle

<!-- LIMITS -->

## Measured against other tools

<!-- BENCH -->

## How it works, and why

<!-- DESIGN -->

## How AI tools were used

<!-- AI -->

attack   re.fullmatch(P, 'a' + 'a' * 23 + '!')
where    (\w+\s?)*
curve        chars        time
               ...  (15 shorter inputs not shown)
                18        9 ms
                19       19 ms
                20       35 ms
                21       68 ms
                22      137 ms
                23      279 ms
                24      569 ms
                25      1.16 s  <- hang
growth   x2.0 per +1 chars
fix      P = r'^(?>(\w+\s?))*

## What it does

`python3 -m hangproof check PATTERN` decides whether `re.search` (or `--mode match|fullmatch`) can backtrack catastrophically on some input, and:

1. **Finds the attack.** It analyses the pattern *as CPython's own parser compiles it* (`re._parser`), builds the backtracking automaton and looks for exponential (EDA) and polynomial (IDA, degree k) ambiguity, then constructs the prefix, pump and suffix that force the engine to try every path.
2. **Proves it.** It runs the attack in a child process against the real `re` module, growing the input until a run takes longer than the budget (1 s by default), and prints the measured curve and a one-line reproduction you can paste into a Python prompt. **It never says "hangs" without a measured run.**
3. **Proves the fix.** It rewrites the pattern with meaning-preserving rules (possessive quantifiers and atomic groups from Python 3.11, collapsed nested repeats, a search-start guard) and accepts a rewrite only when the attack now runs in under 10 ms **and** the old and new patterns agree (match, span and group spans) on thousands of generated strings. It then re-analyses the rewrite and tells you what worst case is left.

`python3 -m hangproof scan PATH` finds every regex in a Python codebase (via `ast`, never by importing it), works out how each one is called, and checks it.

## Run the tests (Precision)

```
python3 -m unittest discover -s tests
```

<!-- TEST_SUMMARY -->

## Edge cases, named and tested

<!-- EDGE_CASES -->

## What it does not handle

<!-- LIMITS -->

## Measured against other tools

<!-- BENCH -->

## How it works, and why

<!-- DESIGN -->

## How AI tools were used

<!-- AI -->

         1. atomic group: (\w+\s?)*
         evidence: the attack now runs in < 0.01 ms; same result as the original on all 5,000 test strings
         residual worst case: safe
```

Or try it without installing anything: **https://hk-codeolympics-com-winte.fly.dev**

## What it does

`python3 -m hangproof check PATTERN` decides whether `re.search` (or `--mode match|fullmatch`) can backtrack catastrophically on some input, and:

1. **Finds the attack.** It analyses the pattern *as CPython's own parser compiles it* (`re._parser`), builds the backtracking automaton and looks for exponential (EDA) and polynomial (IDA, degree k) ambiguity, then constructs the prefix, pump and suffix that force the engine to try every path.
2. **Proves it.** It runs the attack in a child process against the real `re` module, growing the input until a run takes longer than the budget (1 s by default), and prints the measured curve and a one-line reproduction you can paste into a Python prompt. **It never says "hangs" without a measured run.**
3. **Proves the fix.** It rewrites the pattern with meaning-preserving rules (possessive quantifiers and atomic groups from Python 3.11, collapsed nested repeats, a search-start guard) and accepts a rewrite only when the attack now runs in under 10 ms **and** the old and new patterns agree (match, span and group spans) on thousands of generated strings. It then re-analyses the rewrite and tells you what worst case is left.

`python3 -m hangproof scan PATH` finds every regex in a Python codebase (via `ast`, never by importing it), works out how each one is called, and checks it.

## Run the tests (Precision)

```
python3 -m unittest discover -s tests
```

<!-- TEST_SUMMARY -->

## Edge cases, named and tested

<!-- EDGE_CASES -->

## What it does not handle

<!-- LIMITS -->

## Measured against other tools

<!-- BENCH -->

## How it works, and why

<!-- DESIGN -->

## How AI tools were used

<!-- AI -->

## Layout

```
hangproof/      the tool: syntax, nfa, paths, views, alphabet, attacks, ambiguity (analysis); prove; fix/ (rules, writer, verify); scan; report; api; __main__
tests/          unittest suite (one command, above)
data/           regexes.json (development set) and heldout.json, every row with its source URL
bench/          run.sh, bench.py, scan_known.py, METHOD.md, numbers.json, scan_known.json
web/            the live demo (standard library http.server) and its page
```

Made by Touko Ursin.
