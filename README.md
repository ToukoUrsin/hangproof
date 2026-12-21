# hangproof

**Can this regular expression hang your Python service? hangproof answers with a measurement, not a warning, and then writes a fix that it tests.**

Live demo: **https://hk-codeolympics-com-winte.fly.dev** · Discipline: **Precision** · Python 3.11 to 3.15, standard library only, zero dependencies

Unlike the tools it is benchmarked against below, it proves each hang by timing CPython's own `re` on the attack it built, follows CPython's semantics where they differ from JavaScript's ([the Python-only study](docs/RESULTS.md)), and checks every rewrite it suggests before showing it.

```
git clone https://github.com/ToukoUrsin/hangproof && cd hangproof
python3 -m hangproof check '^(\w+\s?)*$' --mode fullmatch
```

Real output (exit code 1 means a measured hang, 4 a static finding not yet proven; `--json` for machines):

```
HANGS: re.fullmatch took 1.19 s on a 25-character input (exponential); severe: under 1,000 characters of input are enough
pattern  P = r'^(\w+\s?)*$'
attack   re.fullmatch(P, '_' + 'a' * 23 + '!')
where    (\w+\s?)*
why      'a' can be read at least 2 ways by (\w+\s?)*: inside one round or as a new round; each extra 'a' multiplies the ways by at least 2
curve        chars        time
               ...  (15 shorter inputs not shown)
                18        8 ms
                19       17 ms
                20       35 ms
                21       70 ms
                22      144 ms
                23      298 ms
                24      587 ms
                25      1.19 s  <- hang
growth   x2.0 per +1 chars
fix      P = r'^(?>(\w+\s?))*$'
         1. atomic group: (\w+\s?)* -> (?>(\w+\s?))*
         evidence: the attack now runs in < 0.01 ms; every step proven by a rule; same results on 5,000 test strings
         python: needs Python 3.11+ (possessive quantifiers or atomic groups); --target-python X.Y finds rewrites for an older Python
         drop-in for: re.search, re.match, re.fullmatch, finditer/findall/sub/split, a search from a later pos, a match from a later pos, a fullmatch from a later pos
         residual worst case: safe
```

- **It proves what it claims.** On 191 regexes from published ReDoS advisories it proved a hang with a measured run on 184 (recheck's attacks, replayed in Python, on 170), and all 268 times it printed HANGS in the bench, an independent re-measurement confirmed the hang.
- **It finds them in real code.** On 31 old PyPI releases that shipped a published ReDoS regex, `scan` found the advisory regex at its exact file and line in 24 and proved all 24 hangs.
- **Its fixes keep the meaning.** Of 17 published patches that replaced the regex, 14 changed what it matches; hangproof verified a fix for 7 of the 17 (4 of them among those 14), and none of the 7 changed a single result on strings it had never seen.

## Verify it in a few minutes

Four commands, each with its exit code and what it prints. The times and input lengths depend on the machine, so the expected output below leaves them out:

```
$ python3 -m hangproof check '^(\w+\s?)*$' --mode fullmatch
    exit 1; first line "HANGS: re.fullmatch took ...", on an input of a few dozen characters
$ python3 -m hangproof check '^[a-z0-9]+(?:-[a-z0-9]+)*$' --mode fullmatch
    exit 0; first line "SAFE: re.fullmatch cannot backtrack catastrophically on this pattern (no ambiguous loop)"
$ python3 -m unittest tests.quick
    exit 0; last line "OK", in under a minute on 2 vCPU
$ python3 -m bench.spot_check
    exit 0; "static verdicts match on 20 of 20 rows" (a borderline row that flips is reported as noise)
```

Or try it in a browser, nothing to install: **https://hk-codeolympics-com-winte.fly.dev**

`python3 -m hangproof demo cloudflare` replays the regex that took Cloudflare down for 27 minutes in 2019. Its output, and every study behind the numbers above (development and held-out sets against three other tools, CPython-only semantics, real releases, published patches, every edge case by its test, the fuzzer and the mutation tester), is in **[docs/RESULTS.md](docs/RESULTS.md)**.

## How it works

1. **It analyses what CPython runs.** It parses with `re._parser`, the parser `re.compile` itself uses, so CPython's own rewrites are what gets analysed: `(a|a)*` becomes `a(?:|)` inside its loop (anchored, it hangs Python in seconds), `(\d|\w)+` becomes one class and is linear in Python, the opposite of what a JavaScript-minded tool concludes.
2. **It builds the attack.** On a position automaton it looks for the two structures that make a backtracking engine blow up (Weideman et al., 2016): two loops on the same word (exponential) and a chain of k loops that trade characters (polynomial, degree k). It turns each into a prefix, a pump and a suffix that makes the match fail. The call mode (`search`, `match`, `fullmatch`) changes the answer, so every verdict names it.
3. **It measures before it claims.** The attack runs against the real `re` in a separate process, growing until one run takes over 1 s of CPU time; it never prints HANGS without that run. A SAFE verdict must also survive a measured sweep of generic attacks.
4. **It tests its fix.** It tries rewrites that keep the meaning by construction first and atomic groups last, and keeps one only if the attack now runs in under 10 ms, old and new agree on thousands of generated strings, and the prover finds no hang left up to 100,000 characters. A rewrite that still hangs is shown as a partial, never as the fix. On the development set it found a fix for 74 of the 184 advisory regexes it proved hang.
5. **It scans codebases.** `scan PATH` reads every literal regex passed to `re` with `ast` (it never imports your code), works out how each one is called, and measures the ones it flags; `--diff` turns verified fixes into a patch.

Words the output uses:

- **pump**: the attack string is a prefix, a pump repeated n times, and a suffix that makes the match fail; the pump is the part that grows.
- **round**: one pass through a loop such as `(\w+\s?)*`; "a new round" means the loop starts over.
- **reading**: one way the regex can match a piece of the input; a hang needs a pump the regex can read in at least 2 ways, so the ways multiply as the pump repeats.
- **spelling**: choosing the pump's actual characters so that the pattern's anchors and lookarounds let it through.

Every step in detail, with the reasons behind it: [docs/DESIGN.md](docs/DESIGN.md). One analysis traced through every function: [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md).

## Fix a codebase: `scan --diff`

`python3 -m hangproof scan PATH --diff` prints a unified diff that replaces each proven-hanging regex literal with its verified rewrite, in the literal's own quoting style; stderr says where to apply it (`patch -p1 -d DIR`, or `git apply` from that folder). It never edits files, and it leaves alone every site it cannot rewrite exactly (concatenated or f-string literals, patterns passed through a name, uses the fix was not checked for, such as `findall` when it was verified for `re.search`), saying why on stderr. Some rewrites use possessive quantifiers or atomic groups, which need Python 3.11; `--target-python X.Y` (on `check` and `scan`) offers only rewrites that run on that older Python, and the line stderr prints for each rewritten site says which Python its rewrite needs. On configobj 5.0.8, the release with CVE-2023-26112, which supports Python 3.5 and later, the hunk for the advisory's regex is (made by `python3 -m bench.demo_configobj`, which downloads that release and runs the command; also in [docs/demo-configobj.diff](docs/demo-configobj.diff)):

```
$ python3 -m hangproof scan src/configobj/validate.py --diff --target-python 3.5
--- a/validate.py
+++ b/validate.py
@@ -541,7 +541,7 @@
     """
 
     # this regex does the initial parsing of the checks
-    _func_re = re.compile(r'(.+?)\((.*)\)', re.DOTALL)
+    _func_re = re.compile(r'(.[^\(]*)\((.*)\)', re.DOTALL)
 
     # this regex takes apart keyword arguments
     _key_arg = re.compile(r'^([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(.*)$',  re.DOTALL)
```

## What it does not handle

- **Backreferences and conditionals** (`\1`, `(?(1)a|b)`) are not analysed, so a pattern containing them is never called safe. A hang elsewhere in the pattern is still found and reported as usual (HANGS, exit 1, when a measured run proves it), with the construct listed as not analysed; otherwise the verdict is UNSUPPORTED, "not fully analysed" (exit 3).
- **Lookarounds whose body contains an atomic group, a backreference or a very large repeat** are assumed to pass; the output says so in a note.
- **Large bounded repeats** (e.g. `{1,1000}`) are analysed as unbounded, with a note; the measured proof still runs the real pattern.
- **The static degree is an upper bound.** The proof measures the real growth; some pumps are reported as "unconfirmed" when no attack makes the whole match fail, and they are never used to call a pattern safe.
- **Nesting deeper than 200 groups** is refused as not analysed (Python's own recursion limit is near 1,000 frames).
- **Proof times are CPU times:** the CPU seconds CPython's re spent on the attack in a separate child process, so load does not change a verdict. One case is not exact: an attack whose run lands right at the 1 s line can flip between proven and not proven from one run to the next, and the bench reports such rows as borderline. The analysis' own 10 s safety net also counts CPU time. The fix search's limits are on CPU time and counted work; only its 60 s wall-clock safety net, which a very slow or overloaded machine can reach, depends on load, and the output says when it fired.
- **Analysis budget.** A pattern whose analysis runs out of its work budget is reported as not fully analysed, never as safe.
- **A fix can leave a slower worst case.** For some patterns (a literal followed by `.*` under `re.search`, for example) the rewrite rules find nothing that makes Python's backtracking engine linear; hangproof then shows the best verified rewrite and the residual it measured, or says that no verified rewrite exists. The fix search stops after a fixed amount of work (150,000 test-string runs), or at a 60 s safety net on a very slow machine, and says which.
- **Severity comes from the shortest attack hangproof found.** "severe" means the proof needed at most 1,000 characters of input. A shorter attack may exist that it did not find (for example when a lookahead guards the loop), so "needs long input" is an upper bound on the input an attacker needs, not a guarantee that short inputs are harmless; a CI gate that lets those through accepts that risk.
- **`scan` analyses str patterns only:** a bytes pattern such as `rb"(a+)+$"` is listed as SKIPPED and counted as not analysed.
- **`scan` reads literal patterns at `re` call sites only:** a pattern built at run time is listed as skipped, with the reason, and one passed through a wrapper function or stored in a lexer's token table is not seen.
- **Platforms.** It uses only portable standard-library calls (processes, threads and queues; no `select`). The full suite passes on Linux (CPython 3.12); it has not been run on Windows, where the CPU-time limit on a runaway match falls back to a wall-clock kill. It models CPython's `re`; the third-party `regex` module, PyPy and other engines behave differently.

## Run the tests (Precision)

```
python3 -m unittest discover -s tests     # the full suite: the test command
python3 -m unittest tests.quick           # the quick tier, under a minute on 2 vCPU
```

The full suite is one command, standard library only: about 920 tests in about twelve minutes on 2 vCPU. The quick tier is the same suite without the slow tests listed in `tests/quick.py` (they prove real hangs by timing CPython's `re`, wait out the tool's own deadlines, or load the machine on purpose): about 780 tests from every test module in under a minute on 2 vCPU, and the tier `bench/mutation.py` runs against each mutant. The quick tier passes on CPython 3.11, 3.12, 3.13, 3.14 and 3.15, and the full suite on 3.12 ([docs/PYTHON_VERSIONS.md](docs/PYTHON_VERSIONS.md)). hangproof reads CPython's private regex parser, so it checks that parser's shape when it is imported and refuses to run, naming the Python version, if the shape differs. Exit codes of the CLI: 0 safe, 1 hangs (proven by a measured run), 2 usage error or invalid pattern, 3 unsupported or not fully analysed, 4 can hang (a static finding no measured run has proven).

## How AI tools were used

Built by AI agents (Claude) run by Touko Ursin during the event window (18 to 21 December 2026), under a written design contract; separate agents that had not written the code acted as hostile testers. The details, and how every dataset regex was checked against its source, are in [docs/RESULTS.md](docs/RESULTS.md#how-ai-tools-were-used).

## Layout

```
hangproof/   the tool: syntax, nfa, paths, views, alphabet, attacks, ambiguity (analysis); prove; fix/ (rules, writer, verify); scan; diff; notation; report; api; __main__
tests/       unittest suite (one command, above)
data/        regexes.json (development set) and heldout.json, every row with its source URL
bench/       run.sh, bench.py, scan_known.py, patch_vs_fix.py, fuzz.py, mutation.py, METHOD.md and their JSON results
web/         the live demo (standard library http.server, one process group per check) and its page
docs/        RESULTS.md (every study and number), DESIGN.md (the rules every output follows and how each step works), WALKTHROUGH.md, PYTHON_VERSIONS.md, the demo outputs, the submission text
```

Made by Touko Ursin.
