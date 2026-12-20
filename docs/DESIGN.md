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
  thousands of generated strings, in every call shape it is offered for. A fresh analysis
  states its remaining worst case. A rewrite that fails is shown as a rejected candidate,
  never in the fix slot; JSON gives it a separate `candidate` key. A rewrite that means the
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

## Why the analysis reads CPython's own parse tree

`syntax.py` parses with `re._parser`, the parser `re.compile` uses, so the analysis
sees the pattern after CPython has rewritten it. For example, `(a|a)*` and `(\d|\w)+`
behave differently in Python than they read on the page. The README section "How it
works, and why" gives the examples.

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

### budget.py: work units and the safety net

The analysis is limited by units of work (an edge looked at, a product state built, a
character simulated), not seconds, so a pattern gets the same verdict on any machine.
Past the limit the verdict is "not fully analysed", never "safe". A safety net of 10 s of
CPU time remains, reported apart; the wall clock only backs it up.

### prove.py: measuring the hang

The attack is timed in CPython's own `re`, in a child process that can be killed,
growing n (one pump at a time for an exponential pump, doubling for a polynomial one)
until a run passes the budget, up to 100,000 characters. A run far past the budget is
bisected down to one just past it. Every time is the CPU time of the `re` call, so a busy
machine does not change it. The growth is a least-squares fit on the runs of at least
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
