# Walkthrough: one analysis, step by step

This page follows two real analyses through every part of hangproof:
`^(\w+\s?)*$` under `re.fullmatch` (exponential), then `\s+$` under `re.search`
(quadratic). Every block of output below was printed by `docs/walkthrough.py`, which calls
the same functions the tool calls and prints what they return. Run it yourself:
`python3 docs/walkthrough.py` (CPython 3.11+, a few seconds).

## Words used

- **Backtracking matcher**: CPython's `re`. When one way of matching fails, it goes back
  and tries the next way. If a string can be matched in very many ways and then fails, it
  tries them all: that is a hang (ReDoS).
- **Position automaton** (also called a Glushkov automaton): one state per character the
  pattern can read, and an edge from position x to position y when y can read the next
  character after x. A run of this automaton is exactly one way the matcher can go.
- **Parse count**: how many different ways lead along one edge without reading a character
  (through empty alternatives, skipped optionals). Two ways = two parses to backtrack.
- **Product**: k copies of the automaton reading the same string together; a state is a
  tuple of positions, one per copy. It shows whether one string can be read in several ways.
- **EDA** (exponential degree of ambiguity): a string w that leads from a position back to
  itself in two different ways. Then w repeated n times can be read in 2^n ways.
- **IDA** (infinite degree of ambiguity, polynomial): loops L1 ... Lk and one string w that
  can stay in each loop or move on to the next. w * n can be split among k loops in ~n^(k-1)
  ways, each costing ~n: time ~n^k.
- **Pump, prefix, suffix**: the attack is prefix + pump * n + suffix. The prefix reaches the
  loop, the pump repeats it, the suffix makes the match fail so every way gets tried.

## The pipeline, with files

| Step | Function (file) | What it gives |
|---|---|---|
| 1 | `parse` (hangproof/syntax.py) | CPython's own parse tree, converted to small node classes |
| 2 | `build` (hangproof/nfa.py) | the position automaton with parse counts and assertions |
| 3 | `_PumpFinder._exponential`, `_polynomial` (hangproof/ambiguity.py), `View.successors` (hangproof/views.py) | EDA cycles and IDA chains |
| 4 | `AttackBuilder.confirm` (hangproof/attacks.py) | prefix, pump and suffix, checked on real strings |
| 5 | `prove` (hangproof/prove.py) | a timed curve from CPython's re |
| 6 | `suggest` (hangproof/fix/__init__.py) | a rewrite, verified to mean the same |

`ambiguity.analyse` runs steps 1 to 4; `api.check` adds steps 5 and 6.

## Example 1: `^(\w+\s?)*$` under re.fullmatch

### Step 1: what re._parser returns

`syntax.parse` (hangproof/syntax.py) calls CPython's own parser, the one `re.compile` uses, so
we analyse exactly what the matcher runs (it rewrites some patterns, e.g. `(a|a)` into
`a(?:|)`). `_Converter` turns the opcode lists into nodes; `render` writes them back.

```
=== re._parser.parse(pattern).dump()   (CPython's own parse tree)
AT AT_BEGINNING
MAX_REPEAT 0 MAXREPEAT
  SUBPATTERN 1 0 0
    MAX_REPEAT 1 MAXREPEAT
      IN
        CATEGORY CATEGORY_WORD
    MAX_REPEAT 0 1
      IN
        CATEGORY CATEGORY_SPACE
AT AT_END

=== syntax.render(syntax.parse(pattern).root)
^(\w+\s?)*$
```

### Step 2: the automaton

`nfa.build` (hangproof/nfa.py) creates one position per character class (`\w`, `\s`) and links
them (`_Builder.link`). Each edge carries its parse count and the assertions it crosses
(`^` and `$` become gates such as `\A`).

```
=== nfa.build: positions, edges (target x parse count [assertions]), final
  0: start    loop -                              -> 1x1 [\A]  final (behind an assertion)
  1: \w       loop \w+                            -> 1x2, 2x1  final (behind an assertion)
  2: \s       loop (\w+\s?)*                      -> 1x1  final (behind an assertion)
```

The key line is `1: \w -> 1x2`: after a word character, the next one can be read in **two**
ways. Either `\w+` goes on, or `\w+` ends, `\s?` matches nothing and the outer `*` starts a
new round. `_Builder._unbounded` adds the second way when it links the loop's end back to its
start; the two contributions are summed into the count.

### Step 3: finding the EDA cycle

`_PumpFinder._exponential` (hangproof/ambiguity.py) explores the pair product: two runs that
read the same characters. `View.successors` (hangproof/views.py) lists every next pair and marks
a step as a *twin* when both runs take the same edge by different parses. `components`
(hangproof/graphs.py) groups the pairs into cycles, and `_eda_cycle` looks in each for a diagonal pair
(both runs on one position) that can go round in two ways:

```
=== ambiguity._PumpFinder._eda_cycle: cycles with two ways round
  pair states [(1, 1), (2, 2)] -> pumps from position 1, word 'a'
```

From pair (1, 1) the twin edge 1 -> 1 reads one character in two ways and stays at (1, 1).
So the word "a" doubles the number of ways every time it is repeated.

### Step 4: building and checking the attack

`AttackBuilder.confirm` (hangproof/attacks.py) turns that cycle into a Pump:

- `_prefix` finds the shortest string from the start to position 1 that passes every
  assertion on the way (here one word character).
- `_spellings` picks the characters of the pump (the cycle only says "a word character").
- `_failing_attack` simulates the automaton on prefix + pump * 40 + each candidate ending and
  keeps one after which no run succeeds: "!" (no word character, no end).
- `_growth` counts the automaton's runs (`_work`) at n = 32 and n = 64 pumps, with every
  assertion evaluated exactly. A pump whose count grows only linearly is dropped.

```
=== ambiguity.analyse: the steepest pump
  Pump(kind='exponential', degree=None, prefix='_', pump='a', suffix='!', where='(\\w+\\s?)*')

=== attacks.AttackBuilder._failing_attack: prefix and suffix that make re fail
  ('_', '!')

=== attacks.AttackBuilder._work: runs of the automaton, n = 32 and n = 64 pumps
  n=32: 8589934591 runs in all, 4294967296 succeed
  n=64: 36893488147419103231 runs in all, 18446744073709551616 succeed
```

The run count goes from about 2^33 to 2^65 when n doubles: exponential, confirmed. (The
"succeed" column counts runs that reach the pattern's end; with the "!" suffix none of them
can, which is why every one of them gets backtracked.)

### Step 5: proof in CPython's re

`prove.prove` (hangproof/prove.py) times `re.fullmatch` on prefix + pump * n + suffix in a child
process that is killed if it runs too long. For an exponential pump it adds one pump at a
time and stops once a run takes over the budget (1 s):

```
=== prove.prove: re timed in a child process, attack growing until it takes 1 s
       16 chars    0.0023 s
       17 chars    0.0056 s
       18 chars    0.0091 s
       19 chars    0.0300 s
       20 chars    0.0377 s
       21 chars    0.0739 s
       22 chars    0.1715 s
       23 chars    0.2910 s
       24 chars    0.6593 s
       25 chars    1.1906 s
  proven=True  growth=x2.0 per +1 chars
```

(Lines for 3 to 15 characters, all under 0.002 s, are left out here.) Each extra character
doubles the time: 25 characters take over a second.

### Step 6: the fix

`fix.suggest` (hangproof/fix/__init__.py) tries rewrites from `fix.rules.candidates`
(hangproof/fix/rules/), most certain first: collapsing duplicates, cutting a scan at its first
delimiter, possessive repeats, a guard on where re.search starts, those combined, then atomic
groups. Each candidate must (a) run the attack in under
10 ms (`FAST_S` in hangproof/fix/verify.py), and (b) give the same results as the original on
5,000 generated strings. Then `ambiguity.analyse` runs again on the rewrite: that is the
"residual".

```
=== fix.suggest: rewrites tried in order, first verified one kept
  pattern  '^(?>(\\w+\\s?))*$'
  how      atomic group: (\w+\s?)* -> (?>(\w+\s?))*
  agreed on 5000 strings, disagreed on 0; attack now 0.0000 s; residual: safe
```

An atomic group keeps the first way each round matched and never tries another, so the two
ways round the cycle are gone.

## Example 2: `\s+$` under re.search

### Steps 1 and 2: parse and automaton

```
=== re._parser.parse(pattern).dump()   (CPython's own parse tree)
MAX_REPEAT 1 MAXREPEAT
  IN
    CATEGORY CATEGORY_SPACE
AT AT_END

=== nfa.build: positions, edges (target x parse count [assertions]), final
  0: start    loop -                              -> 2x1, 1x1
  1: \s       loop \s+                            -> 1x1  final (behind an assertion)
  2: (?s:.)   loop re.search retrying at every start position -> 2x1, 1x1
```

Position 2 is not in the pattern. re.search tries the pattern at every start position;
`_Builder.finish` models that as a loop that reads any character before the pattern begins.
No edge has a count of 2, so there is no EDA here.

### Step 3: finding the IDA chain

`_PumpFinder._polynomial` (ambiguity.py) lists the loops (`_loops`), pairs each loop with the loops
it can reach (`_ordered_pairs`) and looks for a *link* word w (`_links`): w can keep a run in
the first loop, move a second run from the first loop into the second, and keep a third run
in the second loop, all reading the same characters. That is a path in the triple product,
found here by `_quick_link_word` (one run at a time; the general case uses `shortest_path` in
hangproof/graphs.py on triples):

```
=== ambiguity._PumpFinder._links: loops and the words that link them
  loops: [[2], [1]]
  loop [2] -> loop [1]: word ' '
```

Two loops linked by " ": a chain of length 2, so time ~n^2. On " " * n the matcher starts at
each of the n positions, and each start reads the rest of the spaces before `$` fails.
`_chain` finds the longest chain one word links. `AttackBuilder.idle_scan_spellings` checks, spelling by
spelling, that the search really reaches the later starts (it would not if the pattern always
matched at the first one, or right after the first pump).

### Step 4: the attack and its growth

```
=== ambiguity.analyse: the steepest pump
  Pump(kind='polynomial', degree=2, prefix='', pump=' ', suffix='!', where='re.search retrying at every start position, then \\s+')

=== attacks.AttackBuilder._failing_attack: prefix and suffix that make re fail
  ('', '!')

=== attacks.AttackBuilder._work: runs of the automaton, n = 32 and n = 64 pumps
  n=32: 560 runs in all, 32 succeed
  n=64: 2144 runs in all, 64 succeed
```

Doubling n multiplies the runs by 2144 / 560 = 3.83, so log2 of the growth is 1.94: degree 2
is confirmed (`round(1.94)`, and it is above the 1.5 that separates linear from super-linear).

### Step 5: proof

```
=== prove.prove: re timed in a child process, attack growing until it takes 1 s
     1025 chars    0.0042 s
     2049 chars    0.0163 s
     4097 chars    0.0672 s
     8193 chars    0.2741 s
    16385 chars    1.0679 s
  proven=True  growth=~n^2.0
```

(Lines for 2 to 513 characters, all under 0.002 s, are left out.) For a polynomial pump
`prove` doubles the input: the time grows x4 per doubling, which is n^2.

### Step 6: the fix

```
=== fix.suggest: rewrites tried in order, first verified one kept
  pattern  '(?<!\\s)\\s+$'
  how      search starts only where a run of the leading repeat begins: (?<!\s) before \s+; same results only for re.search, re.match, re.fullmatch, finditer/findall/sub/split: not a drop-in for a search from a later pos
  agreed on 5000 strings, disagreed on 0; attack now 0.0001 s; residual: safe
```

The lookbehind `(?<!\s)` lets a search start only where a run of spaces begins, so the n
starts inside the run fail at once. The residual analysis finds the rewrite safe because
`_growth` evaluates the lookbehind exactly: the second loop is entered only once, and the run
count no longer grows faster than the input.

## Where to look next

- docs/walkthrough.py: the script that printed all of the above.
- tests/test_engine.py: one named test per behaviour, including these two patterns.
- The module docstrings of syntax.py, nfa.py, paths.py, views.py, attacks.py and ambiguity.py
  explain the design decision behind each step.
