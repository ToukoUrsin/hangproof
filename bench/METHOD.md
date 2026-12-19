# How the benchmark numbers are made

Every number about hangproof's accuracy in the README comes from bench/numbers.json, and that file
comes from one command. This page says what that command does, what each number means, which
parts are noise, and where hangproof (and the baselines) fail.

## Reproduce

From a clean checkout, with Python 3.11 or newer, pip, Node.js 22 or newer, npm and network
access (for the two baseline installs):

    bash bench/run.sh

run.sh installs regexploit 1.0.0 (pip, into bench/_work/python) and recheck 4.6.2 (npm, into
bench/_work), then runs python3 -m bench.bench over both datasets and writes bench/numbers.json.
hangproof itself is imported from the checkout and needs nothing installed. The development set
alone takes about 19 minutes on 4 vCPU (most of it timing attacks in child processes). Useful options:
--datasets dev (leave the held-out set alone while developing), --only ID ..., --workers N.

The citations are checked by a second command, which fetches every source page and needs network:

    python3 -m bench.verify_sources     # writes bench/sources_check.json

The unit tests for the datasets and the harness run offline with the rest of the suite
(python3 -m unittest discover -s tests): tests/test_data.py checks the schema of both datasets,
that they share no regex, id or advisory, and that each row's "compiles" field matches the running
Python; tests/test_bench.py checks the harness, the metrics, the bootstrap and the baselines'
adapters on hand-made inputs.

## The datasets

**data/regexes.json, the development set.** Each row is one regex with its provenance:

| field | meaning |
|---|---|
| label | "vulnerable" or "safe", as published (see label_source) |
| label_source | "advisory" (the regex a ReDoS advisory or its fix names as vulnerable), "advisory-fix" (the regex that fix put in its place), "project-source" (a regex from a widely used project with no ReDoS advisory) |
| pattern | the string the program hands to the regex engine (source-language escapes resolved) |
| pattern_original, translation | only where the pattern had to be rewritten for Python (JavaScript (?<name> to (?P<name>) |
| flags | Python flag letters i, m, s, x, a |
| mode | search, match or fullmatch: the Python call with the semantics of the real call site; mode_evidence names that call site |
| lang, package | the language and package the regex came from |
| advisory_url, ref, source_url | the advisory, its CVE/GHSA ids, and the commit or tag-pinned file the regex was copied from |
| literal | the regex text exactly as it appears at source_url (several pieces when the code builds it from several literals) |
| compiles | whether CPython's re accepts the pattern with those flags |

How it was collected: the vulnerable rows come from reviewed GitHub advisories with CWE-1333
(ReDoS) in the pip and npm ecosystems, plus CVE fixes in CPython and the 2019 Cloudflare outage
post; for each advisory the regex was taken from the fix commit's diff, and, where the fix
replaced it, the replacement was added as an "advisory-fix" row. The project-source rows come from
CPython 3.12.8, Django 5.1.4, requests, urllib3, werkzeug, jinja2, packaging, pip, setuptools,
black, markdown and babel at pinned release tags. They were not filtered by how risky they look:
dropping the ones that look super-linear would make every tool's precision look better than it is.

Nothing is typed in by hand. bench/verify_sources.py fetched every source_url and found every
"literal" verbatim in it (bench/sources_check.json). Where the pattern differs from the literal
(escapes resolved, pieces joined, JS named groups translated) the row's note says how.

**Size.** 423 development regexes: 197 vulnerable as published (177 advisories; 67 from Python
projects, 127 from JavaScript, 3 other), 92 published fixes, and 134 regexes from 14 Python
projects. 413 compile in CPython's re; the 10 that do not use JavaScript-only syntax (\p{...},
\u{...}, [^], variable-width lookbehind) and are listed in numbers.json. The compile results are
the same on CPython 3.11, 3.12 and 3.13. Call modes: 314 search, 104 match, 5 fullmatch.

**data/heldout.json, the held-out set.** Written by a different builder from 2024-2026 advisories
and other projects, labelled from the sources before any tool ran on it, and committed before the
bench ever ran. Nothing is tuned on it: it is run once, on the frozen tool, by the final
bench/run.sh. Its schema is lighter (no call mode; flags only in prose in each note), so
bench/datasets.py maps it explicitly: flags from a table of the spellings the notes use, call mode
"search" for every row (the worst case of the three calls), and rows whose note describes a bytes
pattern are run as str patterns and listed under flags_not_expressed in numbers.json.

The held-out rows record only the regex the engine sees, not the text as written, so
bench/verify_sources.py checks them in steps and counts each step on its own: verbatim, then
unescaped (HTML entities and syntax-highlighting tags removed from advisory pages, or the regex
written as a non-raw string literal with doubled backslashes), then joined (both sides reduced
to a skeleton without the seams of adjacent string pieces: quotes, +, whitespace, r/b prefixes,
\t \n \r escapes, trailing comments, diff markers). Committed check (2026-12-19T09:06:05Z): of
80 held-out rows, 71 verbatim, 5 after unescaping, 4 only after joining (listed in bench/sources_check.json), 0 not found; and 423 of 423 development rows with every literal verbatim.

## Two kinds of truth

1. **Advisory label**: vulnerable or safe as published. This is what an advisory database says,
   not what happens in Python: a JavaScript advisory's regex may be harmless in CPython's engine
   (different semantics, e.g. \d, $, or sre's own rewrites), and a published fix, or a regex with
   no advisory, may still hang.
2. **Measured label**: the regex hangs if some attack string of at most 100,000 characters makes
   CPython's re take at least 1 second, under the row's call mode, measured by the bench. The
   attack can come from any tool (hangproof or a baseline). This label is a lower bound: "no
   measured hang" means no tool's attack hung, not that the regex is safe.

## What the bench does with each regex

1. Rows whose pattern does not compile in Python are counted and listed, then left out of every
   rate (they cannot hang in Python).
2. Each tool gives a verdict, reduced to flagged / clear / abstain. Abstain means the tool gave no
   answer: an unsupported construct, a parse error, or its own time limit (60 s for a static
   analysis). hangproof's SAFE is clear, CAN_HANG and HANGS_PROVEN are flagged, UNSUPPORTED and
   INVALID abstain.
3. Every attack a tool offers (up to 3 per tool) is grown and timed by bench/measure.py, the same
   way for every tool: the pump count doubles (1, 2, 4, ...) and the last try is the longest attack
   that fits in 100,000 characters; each try runs re.compile(pattern, flags).<mode>(text) in a
   fresh interpreter (python3 -I) with only the call timed; a try that reaches 1 s is repeated and
   the faster of the two kept; a try still running after 5 s is killed and counted as a hang (5 s of
   wall time is five times the budget). A tool's own claims are never counted, only these runs.
4. hangproof also runs once more with its own proof (check(prove=True)), and every HANGS_PROVEN
   it claims is compared with the bench's measurement of its pumps.

## The numbers in bench/numbers.json

Per dataset and per tool:

- static_vs_advisory: true/false positives and negatives of the static verdict against the
  advisory label. recall = TP / all advisory-vulnerable rows (an abstention on a vulnerable row
  counts as a miss); precision = TP / flagged rows. Also split by source language.
- static_vs_measured: the same counts against the measured label.
- proven: rows where the tool's own attack, measured by the bench, hung; on_advisory_vulnerable
  divided by the vulnerable rows is the proven recall.
- witness_validity: of the rows where the tool offered an attack, the share whose attack hung.
- median_attack_chars: median length of the hanging attacks (shorter is a stronger witness).
- seconds_per_regex: time of the tool's static analysis (median, 95th percentile, total). For
  recheck this is wall time inside one node process running checks in parallel on all cores.
- hangproof_claims: hangproof's own verdicts with its proof run, and how many HANGS_PROVEN claims
  the bench confirmed (unconfirmed_ids lists the rest).
- recall_difference_static / recall_difference_proven: hangproof's recall minus the best
  baseline's (best chosen on the whole set), over the advisory-vulnerable rows, with a 95%
  interval from a paired bootstrap: 10,000 resamples of the rows with replacement (seed 20261219),
  percentile method. Pairing keeps both tools on the same resampled rows.

## How to read the numbers

python3 -m bench.readme_numbers prints every number the README quotes, read from the committed
bench/numbers.json; nothing in it re-measures.

- **recall**: of the regexes published as vulnerable, the share the tool flags. An abstention
  counts as a miss.
- **precision**: of the regexes the tool flags, the share published as vulnerable. Against the
  development set this is a pessimistic number. "Safe as published" covers two kinds of row,
  published fixes and project regexes with no advisory, and neither kind is proved safe. In the
  committed run, 23 of the 88 published fixes and 26 of the 134 project regexes that compile
  still made CPython's re run for at least 1 s on some tool's attack. A tool that flags those is
  right about Python, yet each one counts as a false positive here.
- **proven**: published-vulnerable regexes on which the tool's own attack, grown and timed by the
  bench, made re run for at least 1 s. **proven recall** is that count divided by all
  published-vulnerable regexes. It is the strictest number: a static flag earns nothing here
  without a measured hang.
- **valid**: of the regexes where the tool offered an attack, the share whose attack hung. This
  is witness validity: how often the tool's evidence holds up.
- **measured hang**: the second ground truth. A regex counts as hanging when any tool's attack
  of at most 100,000 characters made CPython's re run for at least 1 s under the row's call mode.
  This is a lower bound, because "no measured hang" only means no tool found one.
  static_vs_measured scores each tool against this truth; clear_but_measured_hang lists the
  regexes a tool called clear that some attack did hang.
- **recall difference**: hangproof minus the best baseline, with a 95% paired-bootstrap interval.
  An interval that contains 0 is not evidence of a difference.
- **median chars / median s**: the median length of the hanging attacks (shorter is a stronger
  witness), and the median time of the static analysis.

## The baselines

- **regexploit** 1.0.0 (Doyensec, pip). Parses with CPython's sre_parse, so it reads Python
  semantics. A ReDoS is reported when "starriness" exceeds 2, the threshold its own command line
  uses. Its witness is the one its Redos.example() prints: prefix + repeated character * n + killer.
- **recheck** 4.6.2 (npm). Checks JavaScript semantics, with its own timeout (10 s) and a fixed
  fuzzing seed (0). It gets the regex as JavaScript would see it: the original source for rows that
  came from JavaScript, otherwise the Python pattern with (?P<name>, (?P=name), \A and \Z rewritten
  to their exact JavaScript spellings; re.match becomes the sticky flag y and re.fullmatch a sticky
  ^(?:...)$; VERBOSE is dropped only where it changes nothing, else recheck abstains. Its attack
  (pumps with prefix, pump and bias, then a suffix) is regrown in Python like every other attack;
  numbers.json lists any attack whose rebuild at recheck's own size differs from recheck's string.
- **safe-regex** 2.1.1's rule, reimplemented in bench/baselines/safe_regex.py on CPython's parse
  tree: vulnerable when the star height (nesting of quantifiers, every ?, *, + and {m,n} counting)
  exceeds 1 or when there are more than 25 quantifiers
  (https://unpkg.com/safe-regex@2.1.1/lib/heuristic-analyzer.js). It gives no attack, so it has no
  proven count.

## What is noise

- **Timing near the 1 s line.** Every hang is a wall-clock measurement on a shared machine (the
  E2B sandbox, 4 vCPU, with 3 workers timing in parallel). A run that reaches 1 s is repeated and
  the faster run kept, and a run killed at 5 s is five times over the line. To see how much this
  moves, we compared the two development runs of 2026-12-19 on the attacks that were identical in
  both (the baselines' attacks): 259 of 259 (44 regexploit, 215 recheck) gave the same hang /
  no-hang outcome. Of the 258 baseline attacks that hung, 83 were killed at 5 s and 97 confirmed
  between 1 and 2 s; none of the 17 that did not hang got above 0.5 s on any try. So outcomes sit
  well clear of the line except for the 1-2 s group, where a slower or faster machine could flip
  a few.
- **The exact times and attack lengths** depend on the machine. The pump count doubles, so an
  attack length can be up to twice the shortest one that would reach 1 s; medians compare tools
  measured the same way, not absolute minimums.
- **recheck's verdicts** can depend on its 10 s wall-clock timeout when its checker falls back to
  fuzzing on a loaded machine; its seed is fixed, so on the same machine the run repeats.
- **The bootstrap intervals** describe which regexes happened to be in the set, not timing
  noise; a difference whose interval contains 0 is not shown.
- **Labels are noisy too.** Advisory labels come from JavaScript and Python advisories alike, and
  this bench times everything in CPython: a JavaScript ReDoS can be harmless in sre (and the other
  way round), and many published fixes and many unflagged project regexes still hang in Python
  (numbers.json lists them under measured_hang.advisory_safe_ids). That is why both truths are
  reported.

## Responsible disclosure

Some regexes that are not published vulnerabilities still make CPython's re run for 1 s or more
on a bench attack: published fixes that did not remove the problem in Python, and regexes in
current releases of popular projects. They may be unreported problems, so the public files name
none of them. bench/bench.py writes two files: the complete results to bench/_work/full.json
(gitignored, never committed) and a redacted bench/numbers.json in which every row labelled
safe as published that the bench measured hanging is dropped from the per-regex records, and its
id removed from every list in the summaries (bench/redact.py; python3 -m bench.redact
regenerates the public file from the full one). Those rows still count in every aggregate
(recall, precision, measured hangs), and numbers.json records how many were withheld under
"redacted". tests/test_data.py fails if numbers.json or this page names any of them.
Published-vulnerable rows, whose advisories are public, keep their ids and attack strings.

## Where hangproof fails

These come from the committed bench/numbers.json (2026-12-19, both datasets, the frozen tool).
Each list can be rebuilt from that file: per tool, clear_but_measured_hang;
static_vs_measured.fp (flagged, but no tool's attack hung it); the abstentions in the per-regex
rows; and hangproof_claims.unconfirmed_ids.

**Development set (413 regexes that compile):**

- **Said clear, but another tool's attack hangs CPython: none.** All 6 published-vulnerable
  regexes that hangproof calls clear also resist every tool's attack. Those 6 are color-string
  hsl, es5-ext, mcp-sdk uri-template, terminal-kit, and the two Django CVE-2023-36053 validators.
  For these, the advisory label (vulnerable) and the measured label (no hang) disagree.
- **Flagged, but its own attack is too weak (2).** hangproof found a pump, but not the steepest
  one. On nltk's comparative keyword regex (CVE-2021-3828) and on one regex labelled safe (not
  named, see "Responsible disclosure" below), recheck's attack hung and hangproof's did not.
- **Flagged, and no tool's attack of at most 100,000 characters reaches 1 s (10).** Most are
  quadratic or cubic shapes in published fixes and project regexes whose growth needs longer
  inputs. Examples: the clean-css, nodemailer, pygments archetype-uuid and uap-core CreativeCloud fixes,
  setuptools' pypi md5 regex, and both vue-cli-plugin-pwa link-icon regexes. One is an exponential
  finding that no measurement confirmed, the jsx-slack fix. These stay CAN_HANG and never become
  HANGS_PROVEN.
- **Abstains (6).** Two cases:
  - Backreferences, where what a group matches depends on the input: platform os-release and
    cross-spawn's fix.
  - The analysis budget (units of work, see the next point): the three dd-trace obfuscation
    regexes, a few hundred alternatives each, and one project regex labelled safe (not named, see
    "Responsible disclosure").

  An abstention counts as a miss in recall, never as safe.
- **Its own proof claims.** 229 of 230 HANGS_PROVEN claims were confirmed by the bench. The
  remaining one is ddtrace-query-string-obfuscation-cve-2026-116588. On it, the bench's static-only
  call stopped at hangproof's analysis budget and abstained, so the bench had no attack to replay,
  while the call with proof finished and proved the hang. The committed run predates the current
  budget: it was then measured in seconds, so two calls on one regex could stop at different
  points. It now counts units of work (states explored, characters simulated), so every call stops
  at the same point on any machine; a separate 10-second wall-clock safety net remains, and when
  it fires the verdict says so ("analysis stopped by the time safety net") instead of "analysis
  budget exceeded".

**Held-out set (80 regexes, aggregate counts only):**

| failure | count |
|---|---|
| said clear, but another tool's attack hangs | 1 |
| flagged, but its own attack too weak | 2 |
| flagged, no tool's attack hangs | 1 |
| published vulnerable, called clear, no tool's attack hangs | 4 |
| abstained | 1 |
| HANGS_PROVEN claims confirmed by the bench | 31 of 31 |

The baselines fail in their own ways:

- **regexploit** only models one repeated character class with starriness above 2, so it misses
  most quadratic regexes.
- **recheck** analyses JavaScript semantics, so some of its attacks miss in Python (sre's
  rewrites, the \d and $ differences). It is still the strongest baseline.
- **safe-regex's** star-height rule has no notion of overlap. It misses quadratic regexes and flags
  nested-but-unambiguous ones.

## Where the datasets are weak

- 186 of the 423 development regexes came from JavaScript projects and are timed in CPython, so
  their advisory label speaks about another engine; numbers.json splits recall by source language.
- Rows taken from a bytes pattern in the source are run as str patterns (their row says so).
- The held-out set records no call site, so all its rows run as re.search, the worst case.
- Some advisories do not name the exact regex; the row's note says how it was picked from the fix.
- "safe" means "no advisory" or "the published fix", not "proved safe": the measured label shows
  how many of them hang.

## Scanning real releases (bench/scan_known.py)

The numbers above test the analysis on regexes handed to it. This one tests the scanner: does
`python3 -m hangproof scan` find an advisory's regex in the real package, at the right place?

    python3 -m bench.scan_known        # needs network to pypi.org; writes bench/scan_known.json

For 31 advisory rows of the datasets whose package is on PyPI, it downloads (sha256-checked
against PyPI) the newest release the GitHub advisory calls vulnerable and the advisory's first
patched release, unpacks both outside the checkout (nothing is installed, imported or run), and
runs the scan CLI on each whole tree. Ground truth comes from the dataset, not from the scanner:
the row's literal text is searched for in the unpacked files (all its pieces, in order, outside
comments). A row counts as found only when a scan site's regex starts on that very file and line
and contains the advisory regex. For each found regex, hangproof's full check then measures the
hang (1 s budget, as the CLI) and looks for a verified fix. In the patched release it records
whether any scan site still holds the advisory regex. Two releases are pinned by hand, with the
reason in the case table: transformers 4.52.0 and wheel 0.38.0 already carry the change.

Committed run (bench/scan_known.json, CPython 3.12.3, proof budget 1 s):

| | count |
|---|---|
| advisory rows | 31 |
| advisory regex present in the vulnerable release's files | 31 |
| regex found at its file and line | 24 |
| ...whose real call mode is among the modes the scan inferred | 24 |
| ...flagged can-hang | 24 |
| ...proven by a measured run of 1 s or more | 23 |
| ...with a verified fix | 16 |
| patched releases where the advisory regex is gone | 30 |

The found regex not proven: nltk-comparative-keyword-cve-2021-3828 (can-hang, 0.794 s at 100,000 characters); it stays can-hang.

The 7 misses are all regexes that no `re` call takes as a literal: lexer and tagger token tables
(pygments, sqlparse, nltk's RegexpTagger and TweetTokenizer tuples), wrappers around `re`
(Django's `_lazy_re_compile`, Mako's `self.match`), and django-wiki's pattern handed to
Markdown's own Pattern class. The scanner does not follow values into other functions, by design;
those regexes are reachable with `hangproof check`. One found regex (GitPython co-authors) is a
longer regex that contains the advisory's quoted part; the output marks it. The one patched release
that still contains its regex (opentelemetry-api 1.45.1) is reported as such: the regex there is
unchanged and still flagged, and this bench does not check what the fix changed instead.

Other regexes the scan flags in these packages are counted per release (other_findings) and never
named. They are static findings, not measured and not reviewed by a person, so they are not claims
of new vulnerabilities.
