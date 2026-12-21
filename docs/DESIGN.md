# Design notes

hangproof answers one question about a Python regular expression: can `re` take
super-linear time on it, and if so, on which input? Every answer is backed by evidence
the user can rerun. [WALKTHROUGH.md](WALKTHROUGH.md) follows one pattern through every
stage. This page covers what holds across all of them.

## Rules every output follows

Each rule has tests that fail if it is broken (named here by file).

- **HANGS only when measured.** A hang is claimed only when CPython's own `re` ran
  for longer than the time budget on the printed attack string, in a child process that
  can be killed. A finding from the analysis alone says "can hang", never "hangs".
  A run stopped at the time limit is reported as "over N s", never as its exact time.
  (`tests/test_cli.py`, `tests/test_prove.py`)
- **Never SAFE about a part that was not analysed.** Backreferences, conditionals, and
  patterns past the analysis budget make the verdict UNSUPPORTED and are named. If a
  hang is found elsewhere in the same pattern, they are still listed.
  (`tests/test_cli.py`, `tests/test_engine.py`)
- **A fix is only offered when it is verified.** A rewrite counts as a fix only if three
  things hold. The attack string no longer hangs it. It agrees with the original on
  thousands of generated strings, in every call shape it is offered for. The prover,
  attacking what a fresh analysis still finds in it, finds no hang up to 100,000
  characters. The fix is shown with the worst case that fresh analysis states. A
  rewrite that fails is shown as a rejected candidate, never in the fix slot; JSON gives it a separate `candidate` key. A rewrite that means the
  same and defuses the attack found, but that the prover still finds hanging on a longer
  input, is labelled a partial with that length (the Cloudflare regex's best rewrite is one).
  (`tests/test_fix.py`, `tests/test_cli.py`)
- **A scan never hides what it did not look at.** Patterns built at run time, flags it
  cannot resolve, and files it cannot read or parse are listed as skipped, with the
  reason. They push the exit code to 3 ("not fully analysed").
  (`tests/test_scan.py`)
- **`scan --diff` never edits a file.** It prints a diff that rewrites a literal only
  when all of these hold: the hang was measured, the fix was verified for every way that
  pattern is used, and Python reads the new literal back as exactly the verified pattern.
  (`tests/test_diff.py`)
- **Hostile input gets one plain line, never a traceback.** Exit codes: 0 safe,
  1 a hang proven by a measured run, 2 usage error or invalid pattern, 3 unsupported or
  not fully analysed, 4 can hang (a static finding no measured run has proven).
  (`tests/test_cli.py`)

## What each step does

`python3 -m hangproof check PATTERN` decides whether `re.search` (or `--mode match|fullmatch`) can backtrack catastrophically on some input, and:

1. **Finds the attack.** It analyses the pattern *as CPython's own parser compiles it* (`re._parser`), builds the backtracking automaton and looks for exponential (EDA) and polynomial (IDA, degree k) ambiguity, then constructs a prefix, a pump and a suffix that force the engine to try every path.
2. **Measures "safe" too.** When the analysis finds nothing, a SAFE verdict still has to survive a bounded sweep of generic attacks (runs of each character class the pattern tells apart, word-plus-separator units, pairs, a lead character before a run, up to 100,000 characters) timed in the real engine. A hang the analysis missed is then reported as proven, with a note that the sweep found it.
3. **Proves it.** It runs the attack in a separate Python process against the real `re` module, growing the input until a run takes longer than the budget (1 s by default), and prints the measured curve and a reproduction you can paste into a Python prompt. **It never says "hangs" without a measured run.**
4. **Tests the fix.** It rewrites the pattern with rules that keep its meaning by construction, each with its proof in the rule's docstring: single-character alternatives merged into one class, nested and duplicate repeats collapsed, a guard on where `re.search` may start, a lazy scan stopped at its first delimiter, possessive quantifiers (Python 3.11+), and all of these combined. Only then does it try atomic groups, which keep the meaning in one proven shape and otherwise only as far as testing shows; their steps say "tested, not proven". Every candidate is then checked in a child process: the attack that hung must now run in under 10 ms of CPU time; the old and new patterns must give the same result (match, span and group spans) on at least 2,000 generated strings, three times as many for a tested-only step, and the fix records which other ways of calling it (another mode, findall or sub, and a search, match or fullmatch from a later position) it holds for; and the rewrite must not hang either: the prover, attacking what a fresh analysis still finds in it, must reach its 100,000-character cap without a run past 1 s. A rewrite that passes all three is the fix, shown with the worst case left in it. One that means the same and defuses the attack but still hangs on a longer input is shown as a partial, never as the fix (the Cloudflare regex's best rewrite is one); one that changes the meaning is shown as a rejected candidate with its counterexample. The [README](../README.md) states how often it finds one.

`python3 -m hangproof scan PATH` finds every regex passed as a literal to an `re` function in a Python codebase (it reads the source with `ast` and never imports it), works out how each one is called, checks it, and measures the ones it flags. `--diff` turns the verified fixes into a patch.

## How it works, and why

A step-by-step walk through two real analyses, with every intermediate value printed by the real functions, is in [docs/WALKTHROUGH.md](WALKTHROUGH.md) (`python3 docs/walkthrough.py` reprints it).

```
pattern ─► syntax ─► nfa ─► ambiguity ─► prove ─► fix/ ─► report
           CPython's  position  EDA / IDA   child-process  rewrite, verify,  text / JSON / diff
           own parser automaton pumps,      timing of re   re-analyse
                                attacks
```

- **Analyse what CPython runs, not what you typed.** `syntax.py` parses with `re._parser`, the parser `re.compile` itself uses. It rewrites patterns before matching: `(a|a)*` becomes `a(?:|)` inside the loop, and `(\d|\w)+` becomes the single class `[\d\w]+`. A tool that reads the pattern text, or that follows JavaScript's semantics, gets these cases wrong in both directions: the first hangs Python in seconds on under 30 characters, the second is linear in Python. Relying on a private module is a deliberate trade: it is the only exact source of truth, it has had its current name since 3.11 (it was `sre_parse` before), and the test suite pins the behaviour we rely on.
- **Find the attack, not just a smell.** `nfa.py` builds a position automaton whose edges count distinct parse paths; `views.py`, `attacks.py` and `ambiguity.py` look for the two structures that make a backtracking engine blow up (Weideman et al., 2016): two different loops through the same state on the same word (exponential, EDA) and a chain of k loops that can trade characters (polynomial of degree k, IDA). They then build a prefix that reaches the loop (satisfying any lookbehind on the way), the pump, and a suffix that makes the overall match fail so the engine has to try every path. Each candidate attack is re-simulated with the assertions and lookarounds evaluated exactly (except the lookarounds listed under limits) before it is reported.
- **The call mode changes the answer.** `re.search` retries from every start position, `re.match` and `re.fullmatch` do not, and `match` stops at the first accepting state while `fullmatch` cannot. CPython also tries alternatives in order. The same pattern can be linear under one mode and exponential under another, so every verdict names its mode, and `scan` works out the mode from the call site.
- **The same answer on every machine.** The analysis budget counts units of real work (edges examined, states built, characters simulated), not seconds, so a slow laptop gets the same analysis as a fast one (the proof's times are CPU times; prove.py below names their one borderline case); a 10-second safety net, which also counts CPU time, is reported separately if it ever fires.
- **Measure before claiming, and never hang.** `prove.py` runs the attack in a separate interpreter (`python -I`) read through a thread and a queue, and kills it at a hard per-run limit, so a runaway match can never hang hangproof itself. It grows the input (pump by pump for exponential, doubling for polynomial, bisecting back when a run overshoots) until a completed run passes the budget, and fits the growth from the measured times. The whole proof stops after 60 s and the fix search after a fixed amount of work (with a 60 s wall-clock safety net); the report says when a limit cut something short.
- **A fix is a claim too.** `fix/` first tries rewrites that preserve meaning by construction (each rule's docstring holds the argument) and an atomic group last, never inside a lookaround, then checks every candidate anyway: the attack must now run in under 10 ms, and the original and the rewrite must agree on match, span and group spans for thousands of generated strings (seeded, so reproducible). A rewrite that disagrees is shown as a rejected candidate with the shortest counterexample, never as a fix. The rewrite is analysed again and the remaining worst case is reported.


## Why the analysis reads CPython's own parse tree

`syntax.py` parses with `re._parser`, the parser `re.compile` uses, so the analysis
sees the pattern after CPython has rewritten it. For example, `(a|a)*` and `(\d|\w)+`
behave differently in Python than they read on the page. The section "How it works, and
why" above gives the examples.

## The analysis, module by module

Each module's docstring says the same in more detail; the names below are the section
titles those docstrings point to. [WALKTHROUGH.md](WALKTHROUGH.md) shows each step's real
output on one pattern.

### nfa.py and paths.py: the automaton

`nfa.py` builds a Glushkov (position) automaton from the parse tree: one state per
character position, no empty moves, built bottom up from each part's first and last
positions (Glushkov 1961; Berry and Sethi 1986). A run of it is a path the backtracking
matcher can walk. Three additions keep it faithful to CPython: each edge counts the parses
that lead along it without consuming a character (capped at 2, kept in `paths.py`), the
assertions each such parse crosses, and the atomic groups and lookarounds each position
lies in. Under `re.search` a scan state loops in front of the pattern, as the matcher
tries every start. Counted repeats up to 16 are unrolled; larger ones become a loop with
their bound recorded. A list of plain words becomes a prefix tree with shared endings.

### views.py and ambiguity.py: finding pumps (EDA and IDA)

The method is Weideman, van der Merwe, Berglund and Watson, "Analyzing matching time
behavior of backtracking regular expression matchers by using ambiguity of NFA" (CIAA
2016), whose criteria are the classical ones for the degree of ambiguity (Weber and Seidl
1991; Allauzen, Mohri and Rastogi 2008). `views.py` steps two or three runs together on
one character: the pair and triple products. EDA (exponential): a cycle in the pair
product that passes through a pair (q, q) and a pair (p, r) with p ≠ r, or takes an edge
with two parses; the word read round it has 2^n parses when repeated n times. IDA
(polynomial): k loops linked by one word that loops in each and leads from one to the
next, found in the triple product; the word repeated n times splits between the loops in
about n^(k-1) ways. Cycles are found with Tarjan's strongly connected components
(`graphs.py`). A pump may not cycle through a position where the match may already end.
With no pump, a fixed input with too many parses is looked for (a FINITE finding). If the
exact automaton is too large for the work limit, counted repeats are analysed again as
loops.

### attacks.py: spelling and checking a pump

The products assume every assertion passes, so each candidate is checked on strings. It
is spelled so the assertions let it through, given a prefix that reaches it and a suffix
that makes the match fail (the shape prefix + pump * n + suffix of Weideman et al.), and
the automaton's runs on it are counted by dynamic programming, with every assertion and
lookaround evaluated exactly. Runs include every path the matcher can take, so a pump
whose run count grows only linearly when the pumps double cannot hang `re` and is
dropped. Nothing else drops a pump.

### why.py: showing why a pump hangs

Each pump the analysis finds carries readings of its pump string, as the automaton holds
them, with spans of the regex as Python's parser reads it. An exponential pump gets two
different readings that both lead back to where they started: in `^(a+)+$` the `a`
after an `a` is read inside the current round of `(a+)+` or as a new round of it. The
line says how many readings it found (at least 2), and each extra `a` multiplies the
readings by at least that many. A polynomial pump gets one reading per loop of its
chain: each loop can take the whole run. The readings come from a depth-first search that
counts an edge made by two links of the construction (a loop's way back and any other)
as two choices; it gives no explanation rather than a guess when it runs out of steps.
Letters that a list of words shares between several words have no single place to show,
and their span is left empty. The spans are in the regex as CPython parses it; when that
differs from the pattern as written (`(a|a)*` reads as `(a(?:|))*`, flags given apart),
the line says so.

### budget.py: work units and the safety net

The analysis is limited by units of work (an edge looked at, a product state built, a
character simulated), not seconds, so a pattern gets the same static verdict on any machine.
Past the limit the verdict is "not fully analysed", never "safe". A safety net of 10 s of
CPU time remains, reported apart; the wall clock only backs it up.

### prove.py: measuring the hang

The attack is timed in CPython's own `re`, in a child process that can be killed,
growing n (one pump at a time for an exponential pump, doubling for a polynomial one)
until a run passes the budget, up to 100,000 characters. A run far past the budget is
bisected down to one just past it. Every time is the CPU time of the `re` call, so load
does not change a verdict; an attack whose run lands right at the 1 s line can still fall
on either side of it from one run to the next, and the bench reports such rows as
borderline. The growth is a least-squares fit on the runs of at least
20 ms.

### sweep.py: a measured check before SAFE

A static method can miss a pump, so before SAFE stands (and before an unproven finding
settles on CAN HANG), a fixed family of generic attacks is timed: one character of each
class the pattern tells apart, alone, in pairs and joined by separators, with a lead
character and a failing ending. An attack that turns heavy or grows at least 3 times per
doubling twice in a row goes to the prover.

## The contracts between stages

- `hangproof/model.py`: the frozen result types (`Pump`, `Proof`, `Fix`,
  `FixStep`, `Result`) and the shared vocabularies (`MODES`, pump kinds).
- `hangproof/report.py`, `result_to_json` and `scan_to_json`: the JSON schema,
  documented key by key and versioned by `JSON_SCHEMA_VERSION`.
- `hangproof/api.py`, `check` and `check_worst`: the one entry point for programs.
