"""Command line interface: ``python3 -m hangproof check|scan|demo``.

Exit codes: 0 safe, 1 a hang proven by a measured run, 2 usage error or
invalid input, 3 unsupported or not fully analysed, 4 can hang (a static
finding no measured run has proven). Every user error is one line on stderr.
"""
from __future__ import annotations

import sys

MINIMUM_PYTHON = (3, 11)


def python_version_problem(version_info) -> str | None:
    """The one line to print when this Python is too old for hangproof, else None."""
    if tuple(version_info[:2]) >= MINIMUM_PYTHON:
        return None
    return (f"hangproof: needs Python {MINIMUM_PYTHON[0]}.{MINIMUM_PYTHON[1]} or newer; "
            f"this is Python {version_info[0]}.{version_info[1]}")


# Checked before importing the package: it reads re._parser, which only has
# that name from 3.11, and its fixes use possessive quantifiers and atomic
# groups, which re only accepts from 3.11. Without this, an old Python dies
# with an ImportError instead of saying what is wrong.
if python_version_problem(sys.version_info):
    print(python_version_problem(sys.version_info), file=sys.stderr)
    sys.exit(2)

import argparse  # noqa: E402  (deliberately after the version check)
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402

from . import api, diff, report  # noqa: E402
from .fix.verify import describe_python  # noqa: E402
from .model import Result, Verdict  # noqa: E402
from .scan import ScanReport, Skipped, scan  # noqa: E402

EXIT_SAFE, EXIT_HANGS, EXIT_USAGE, EXIT_UNKNOWN, EXIT_CAN_HANG = 0, 1, 2, 3, 4
# A reader that closes the pipe early (``| head``) kills a shell command
# with SIGPIPE; 128 + 13 is the status a shell reports for that.
EXIT_BROKEN_PIPE = 141
EXIT_INTERRUPTED = 130

EXIT_CODES = {
    Verdict.SAFE: EXIT_SAFE, Verdict.CAN_HANG: EXIT_CAN_HANG, Verdict.HANGS_PROVEN: EXIT_HANGS,
    Verdict.INVALID: EXIT_USAGE, Verdict.UNSUPPORTED: EXIT_UNKNOWN,
}

FLAG_LETTERS = {"A": re.ASCII, "I": re.IGNORECASE, "M": re.MULTILINE, "S": re.DOTALL,
                "X": re.VERBOSE}

# The WAF rule behind Cloudflare's 27-minute global outage of 2 July 2019,
# copied character for character from the post-mortem:
# https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/
CLOUDFLARE_2019 = (r"""(?:(?:\"|'|\]|\}|\\|\d|"""
                   r"""(?:nan|infinity|true|false|null|undefined|symbol|math)"""
                   r"""|\`|\-|\+)+[)]*;?((?:\s|-|~|!|{}|\|\||\+)*.*(?:.*=.*)))""")

# The trim regex behind Stack Overflow's outage of 20 July 2016, as the post-mortem
# gives it: https://stackstatus.tumblr.com/post/147710624694/outage-postmortem-july-20-2016
STACKOVERFLOW_2016 = r"^[\s\u200c]+|[\s\u200c]+$"

DEMOS = {
    "cloudflare": ("Cloudflare WAF rule, 2 July 2019: it exhausted every CPU core that handles "
                   "HTTP/HTTPS traffic on Cloudflare's network worldwide, and the service went "
                   "down for 27 minutes. "
                   "https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/",
                   CLOUDFLARE_2019),
    "stackoverflow": ("Stack Overflow, 20 July 2016: a post with roughly 20,000 consecutive "
                      "whitespace characters on a comment line made this trim regex backtrack; "
                      "the outage lasted 34 minutes. "
                      "https://stackstatus.tumblr.com/post/147710624694/"
                      "outage-postmortem-july-20-2016",
                      STACKOVERFLOW_2016),
}


# Options of check that take a value: a dash right after one is that value.
_CHECK_OPTIONS_WITH_VALUES = ("--mode", "--flags", "--budget")


class UsageError(Exception):
    """A mistake in how hangproof was called; shown as one line, never a traceback."""


class _Parser(argparse.ArgumentParser):
    # argparse prints the whole usage block and exits; a user error here is
    # one line, and the exit code is ours to choose.
    def error(self, message: str):
        raise UsageError(f"{message} (see: {self.prog} --help)")


def main(argv: list[str] | None = None) -> int:
    _make_output_unbreakable()
    argv = sys.argv[1:] if argv is None else argv
    try:
        args = _parse(argv)
        return args.run(args)
    except UsageError as error:
        print(f"hangproof: {error}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("hangproof: interrupted", file=sys.stderr)
        return EXIT_INTERRUPTED
    except BrokenPipeError:
        _discard_stdout()
        return EXIT_BROKEN_PIPE
    except Exception as error:  # a bug of ours: still one line, never a traceback
        print(f"hangproof: internal error ({type(error).__name__}: {error}); please report "
              "it with the input that caused it", file=sys.stderr)
        return EXIT_UNKNOWN


def _parse(argv: list[str]) -> argparse.Namespace:
    try:
        return _build_parser().parse_args(argv)
    except UsageError as error:
        # argparse reads "-a+" as an unknown option and then misses PATTERN;
        # say what actually went wrong and how to write it.
        dashed = _dash_pattern(argv)
        if dashed is None:
            raise
        raise UsageError("a pattern that starts with '-' must come after --: "
                         f"python3 -m hangproof check -- {_single_quoted(dashed)}") from error


def _single_quoted(text: str) -> str:
    # Always quoted, even when the shell would not need it: a regex shown
    # bare next to -- reads as more options.
    return "'" + text.replace("'", "'\"'\"'") + "'"


def _dash_pattern(argv: list[str]) -> str | None:
    """The argument after "check" in PATTERN's place that argparse took for an option.

    Every option of check is long (--mode, --flags, ...), so a single-dash
    argument can only be a pattern, unless it is the value of the option
    before it (--budget -1) or comes after the pattern (an unknown option).
    """
    if "check" not in argv:
        return None
    arguments = argv[argv.index("check") + 1:]
    for index, argument in enumerate(arguments):
        if argument == "--":
            return None
        if index and arguments[index - 1] in _CHECK_OPTIONS_WITH_VALUES:
            continue
        if argument.startswith("--") or argument == "-h":
            continue
        return argument if argument.startswith("-") and argument != "-" else None
    return None


EPILOG = """\
exit codes: 0 safe, 1 hang proven by a measured run, 2 usage error or invalid
pattern, 3 unsupported or not fully analysed, 4 can hang (not proven)

severity of a proven hang (exit 1), in the JSON of check --json:
  "severity": "severe"            the proof needed at most 1,000 characters
  "severity": "needs-long-input"  it needed more; "attack_length" says how many
Severity comes from the shortest attack found: a shorter one may exist (a
lookahead guarding the loop, say), so "needs-long-input" is an upper bound on
the input needed, not a guarantee that short inputs are harmless.
A CI gate that blocks only severe hangs:
  python3 -m hangproof check --json P | python3 -c \\
    'import json, sys; sys.exit(json.load(sys.stdin)["severity"] == "severe")'
"""


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="python3 -m hangproof",
                     description="Find regular expressions that can hang Python's re, "
                                 "prove the hang by measuring it, and prove a fix.",
                     epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    check = commands.add_parser("check", help="check one pattern",
                                description="Check one regular expression.")
    check.add_argument("pattern", metavar="PATTERN",
                       help="the regex; - reads it from stdin (one trailing newline is dropped). "
                            "A pattern starting with - goes after --")
    check.add_argument("--mode", choices=api.MODES, default="search",
                       help="the re function your code calls (default: search)")
    check.add_argument("--flags", type=_flag_letters, default=0, metavar="LETTERS",
                       help="re flags as letters from AIMSX, e.g. IM for IGNORECASE|MULTILINE")
    _add_budget(check)
    check.add_argument("--no-prove", action="store_true", help="static analysis only; no timing")
    check.add_argument("--no-fix", action="store_true", help="do not look for a rewrite")
    check.add_argument("--json", action="store_true", help="print JSON instead of text")
    _add_target_python(check)
    check.set_defaults(run=_run_check)

    scan_command = commands.add_parser("scan", help="check every literal regex in Python files",
                                       description="Check every literal regex in .py files.")
    scan_command.add_argument("paths", metavar="PATH", nargs="+",
                              help=".py files or directories; a file reached twice is scanned once")
    scan_command.add_argument("--no-prove", action="store_true",
                              help="static analysis only: do not measure the sites it flags")
    _add_budget(scan_command)
    _add_target_python(scan_command)
    output = scan_command.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="print JSON instead of text")
    output.add_argument("--diff", action="store_true",
                        help="print a unified diff that applies every verified fix to a proven "
                             "hang (files are never edited)")
    scan_command.set_defaults(run=_run_scan)

    demo = commands.add_parser("demo", help="run a famous real-world case",
                               description="Check a regex that took down a real service.")
    demo.add_argument("name", choices=sorted(DEMOS))
    _add_budget(demo)
    demo.add_argument("--json", action="store_true", help="print JSON instead of text")
    demo.set_defaults(run=_run_demo)
    return parser


def _add_budget(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--budget", type=_budget_seconds, default=1.0, metavar="SECONDS",
                        help="a measured run this slow proves a hang (default: 1.0)")


def _flag_letters(letters: str) -> int:
    flags = 0
    for letter in letters:
        if letter.upper() not in FLAG_LETTERS:
            raise argparse.ArgumentTypeError(
                f"unknown flag letter {letter!r}; use letters from {''.join(FLAG_LETTERS)}")
        flags |= FLAG_LETTERS[letter.upper()]
    return flags


def _add_target_python(command: argparse.ArgumentParser) -> None:
    command.add_argument("--target-python", type=_python_version, default=None, metavar="X.Y",
                         help="the oldest Python a suggested rewrite must compile on (default: "
                              "this interpreter); below 3.11 no rewrite uses possessive "
                              "quantifiers or atomic groups")


def _python_version(text: str) -> tuple[int, int]:
    match = re.fullmatch(r"3\.(\d{1,2})", text.strip())
    if match is None:
        raise argparse.ArgumentTypeError(f"not a Python 3 version like 3.8: {text!r}")
    return (3, int(match.group(1)))


def _budget_seconds(text: str) -> float:
    try:
        seconds = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number of seconds: {text!r}") from None
    try:
        api.check_budget(seconds)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"{error}, not {text}") from None
    return seconds


def _run_check(args: argparse.Namespace) -> int:
    pattern = _pattern_from_stdin() if args.pattern == "-" else _pattern_from_argv(args.pattern)
    _validate(pattern, args.mode, args.budget)
    result = api.check(pattern, args.flags, args.mode, prove=not args.no_prove,
                       fix=not args.no_fix, budget_s=args.budget, pasted=True,
                       target_python=args.target_python)
    return _emit_result(result, args.json)


def _run_demo(args: argparse.Namespace) -> int:
    story, pattern = DEMOS[args.name]
    if not args.json:
        print(story, flush=True)
    result = api.check(pattern, prove=True, fix=True, budget_s=args.budget)
    return _emit_result(result, args.json)


def _run_scan(args: argparse.Namespace) -> int:
    try:
        found = scan(*args.paths)
    except FileNotFoundError as error:
        raise UsageError(str(error)) from None
    checked, too_long = _check_sites(found, prove=not args.no_prove or args.diff,
                                     fix=args.diff, budget_s=args.budget,
                                     target_python=args.target_python)
    skipped = found.skipped + too_long
    # File names are relative to the one path given, or (with several) to here.
    root = args.paths[0] if len(args.paths) == 1 else os.curdir
    if args.diff:
        _print_diff(root, diff.base_directory(args.paths), checked, skipped)
    elif args.json:
        _print_json(report.scan_to_json(root, checked, skipped, paths=args.paths))
    else:
        text = report.render_scan_text(checked, skipped, found.files_scanned,
                                       colour=report.use_colour(sys.stdout))
        sys.stdout.write(text)
    return _scan_exit_code(checked, skipped)


def _print_diff(root: str, base: str, checked, skipped) -> None:
    """The diff alone on stdout, so it pipes straight into patch; the account on stderr."""
    patch, outcomes = diff.plan(root, checked, base)
    sys.stdout.write(patch)
    if patch:
        # The names in the diff are relative to base, which need not be here.
        quoted = _single_quoted(base)
        print(f"the diff's paths are relative to {base}: apply it with "
              f"patch -p1 -d {quoted}, or with git apply run from {quoted}", file=sys.stderr)
    for outcome in outcomes:
        if outcome.rewritten:
            action = f"rewritten ({outcome.reason})" if outcome.reason else "rewritten"
            action += f"; {describe_python(outcome.needs_python)}"
        else:
            action = f"not rewritten: {outcome.reason}"
        print(f"{outcome.file}:{outcome.line}  {outcome.verdict.value}  {action}",
              file=sys.stderr)
    for item in skipped:
        where = f"{item.file}:{item.line}" if item.line else item.file
        print(f"{where}  skipped  {item.reason}", file=sys.stderr)


def _check_sites(found: ScanReport, prove: bool, fix: bool, budget_s: float,
                 target_python: tuple[int, int] | None = None):
    """Check each site once per distinct (pattern, flags, modes): code bases repeat regexes.

    Every site is analysed statically; only the ones that can hang are then
    measured (and given a fix when asked). Safe sites are not swept: a
    large scan would otherwise time hundreds of harmless regexes.
    """
    checked: list = []
    too_long: list[Skipped] = []
    cache: dict[tuple, Result] = {}
    for site in found.sites:
        if len(site.pattern) > api.MAX_PATTERN_CHARS:
            too_long.append(Skipped(site.file, site.line, f"{site.call}: pattern over "
                                    f"{api.MAX_PATTERN_CHARS:,} characters, not analysed"))
            continue
        key = (site.pattern, site.flags, site.modes)
        if key not in cache:
            cache[key] = _check_site(site, prove, fix, budget_s, target_python)
        checked.append((site, cache[key]))
    return checked, tuple(too_long)


def _check_site(site, prove: bool, fix: bool, budget_s: float,
                target_python: tuple[int, int] | None = None) -> Result:
    static = api.check_worst(site.pattern, site.flags, site.modes, prove=False, fix=False,
                             budget_s=budget_s)
    if static.verdict is not Verdict.CAN_HANG or not (prove or fix):
        return static
    return api.check(site.pattern, site.flags, static.mode, prove=prove, fix=fix,
                     budget_s=budget_s, target_python=target_python)


def _scan_exit_code(checked, skipped) -> int:
    verdicts = {result.verdict for _, result in checked}
    if Verdict.HANGS_PROVEN in verdicts:
        return EXIT_HANGS
    if Verdict.CAN_HANG in verdicts:
        return EXIT_CAN_HANG
    # A regex in the code that is invalid or unsupported, or a file or call we
    # could not read, means the scan cannot vouch for the whole tree.
    if skipped or verdicts & {Verdict.INVALID, Verdict.UNSUPPORTED}:
        return EXIT_UNKNOWN
    return EXIT_SAFE


def _pattern_from_stdin() -> str:
    if sys.stdin is None:
        raise UsageError("PATTERN is -, but there is no stdin to read it from")
    # UTF-8 takes at most 4 bytes a character; one more byte for the trailing
    # newline and one to notice the input is longer, so we never read a
    # gigabyte only to refuse it.
    limit = api.MAX_PATTERN_CHARS * 4 + 2
    data = sys.stdin.buffer.read(limit)
    if len(data) == limit:
        raise UsageError(f"pattern on stdin is over {api.MAX_PATTERN_CHARS:,} characters; "
                         "hangproof analyses at most that many")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise UsageError(f"pattern on stdin is not valid UTF-8 (byte {error.start}: "
                         f"{data[error.start:error.start + 1]!r})") from None
    return text[:-1] if text.endswith("\n") else text


def _pattern_from_argv(text: str) -> str:
    # Undecodable argv bytes arrive as lone surrogates (PEP 383); re would
    # accept them, but they are not the characters the user meant.
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise UsageError("PATTERN is not valid UTF-8") from None
    return text


def _validate(pattern: str, mode: str, budget_s: float) -> None:
    try:
        api.validate_arguments(pattern, mode, budget_s)
    except ValueError as error:
        raise UsageError(str(error)) from None


def _emit_result(result: Result, as_json: bool) -> int:
    if as_json:
        _print_json(report.result_to_json(result))
    elif result.verdict is Verdict.INVALID:
        print(f"hangproof: {'; '.join(result.notes)}", file=sys.stderr)
    else:
        sys.stdout.write(report.render_text(result, colour=report.use_colour(sys.stdout)))
    return EXIT_CODES[result.verdict]


def _print_json(document: dict) -> None:
    # ASCII-only JSON survives any terminal, pipe or locale, lone surrogates included.
    sys.stdout.write(json.dumps(document, indent=2, ensure_ascii=True) + "\n")


def _make_output_unbreakable() -> None:
    # A pattern can hold characters the terminal's encoding cannot show
    # (lone surrogates from source files, say); escape them instead of crashing.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(errors="backslashreplace")


def _discard_stdout() -> None:
    # Python flushes stdout again at exit and would raise a second
    # BrokenPipeError; point it at devnull so the exit is quiet.
    devnull = os.open(os.devnull, os.O_WRONLY)
    os.dup2(devnull, sys.stdout.fileno())


if __name__ == "__main__":
    sys.exit(main())
