"""Find every regex a Python code base hands to ``re``, without running it.

The scanner reads source with ast only: a hostile or broken file can make
it skip that file, never execute anything. Only literal patterns, given
inline or through a name bound once to a literal, are reported as sites;
everything found but not analysable (a pattern built at run time, flags we
cannot resolve, a file we cannot parse) is returned as Skipped, so a clean
scan never hides what was not looked at.
"""
from __future__ import annotations

import ast
import os
import re
import stat
from dataclasses import dataclass, replace
from typing import NamedTuple

from .model import MODES


class ReCall(NamedTuple):
    """How one re function (or the compiled-pattern method of the same name) runs a pattern."""
    mode: str | None       # the call mode; None for compile, which is traced to its uses
    shape: str | None      # the call shape a rewrite must be verified for (see SHAPES)
    flags_at: int          # where flags sits among the module-level function's arguments


# sub, subn, split, findall and finditer all try every start position, as
# search does, and resume after each match, which is the "finditer" shape.
RE_CALLS = {
    "compile": ReCall(None, None, 1),
    "search": ReCall("search", "search", 2),
    "match": ReCall("match", "match", 2),
    "fullmatch": ReCall("fullmatch", "fullmatch", 2),
    "findall": ReCall("search", "finditer", 2),
    "finditer": ReCall("search", "finditer", 2),
    "split": ReCall("search", "finditer", 3),
    "sub": ReCall("search", "finditer", 4),
    "subn": ReCall("search", "finditer", 4),
}
# A compiled pattern has every one of these as a method, except compile itself.
PATTERN_METHODS = {name: call for name, call in RE_CALLS.items() if call.mode}

# The call shapes a rewrite must be verified for (model.Fix.verified_for). A
# rewrite that agrees with the original on one re.search from position 0 can
# still differ where findall resumes after each match, or where pos/endpos
# start or stop the match inside the string. The fixer checks "search_from";
# a match or fullmatch given pos/endpos has a shape no fix is checked for, so
# such a site is never rewritten.
SHAPES = ("search", "match", "fullmatch", "finditer", "search_from", "match_from",
          "fullmatch_from")
# A use the scan could not see needs the rewrite checked for every shape.
UNTRACED_USES = tuple(("an untraced use", shape) for shape in SHAPES)

# Attributes of a compiled pattern that only describe it and run no match.
DESCRIPTIVE_ATTRIBUTES = {"pattern", "flags", "groups", "groupindex"}

FLAG_VALUES = {
    name: int(getattr(re, name))
    for name in ("A", "ASCII", "I", "IGNORECASE", "L", "LOCALE", "M", "MULTILINE",
                 "S", "DOTALL", "U", "UNICODE", "X", "VERBOSE", "NOFLAG")
}
# DEBUG only makes re.compile print its program; it changes no match. Passing
# it on would make our own analysis print into the report.
FLAG_VALUES["DEBUG"] = 0

SKIPPED_DIRECTORIES = {"site-packages", "dist-packages", "__pycache__", "node_modules"}

# A larger .py file is generated data, not code anyone wrote regexes in by
# hand, and parsing it would dominate the scan.
MAX_FILE_BYTES = 10_000_000

_SCOPES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_ALL_MODES_NOTE = "so search, match and fullmatch were all checked"


@dataclass(frozen=True)
class Site:
    """One literal regex handed to re, and the call modes it is run in."""
    file: str
    line: int
    col: int                  # 1-based, as editors count
    pattern: str
    flags: int
    modes: tuple[str, ...]    # every mode the pattern is used in; all of MODES when untraced
    call: str                 # the call as written, e.g. "re.compile" or "rx.search"
    note: str = ""
    # Where the pattern's text starts: the call's own line for an inline literal, the
    # assignment's line for a pattern passed by name. 0 when not recorded.
    pattern_line: int = 0
    # Each use as written (".findall", ".search with pos", "re.sub") with its call
    # shape from SHAPES: what a rewrite must be verified for before it replaces this one.
    uses: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Skipped:
    """Something that may hold a regex but was not analysed, and why."""
    file: str
    line: int                 # 0 when the whole file was skipped
    reason: str


@dataclass(frozen=True)
class ScanReport:
    sites: tuple[Site, ...]
    skipped: tuple[Skipped, ...]
    files_scanned: int


def scan(*paths: str) -> ScanReport:
    """Scan .py files and every .py file under directories, each file once.

    With one path, file names are shown relative to it; with several, each
    name starts with the path it was found under, so it says where it is.
    A file reached through more than one path is scanned once. Raises
    FileNotFoundError when a path does not exist, before anything is
    scanned; every other problem is reported in ScanReport.skipped.
    """
    if not paths:
        raise ValueError("scan needs at least one path")
    for path in paths:
        if not os.path.exists(path):
            raise FileNotFoundError(f"no such file or directory: {path}")
    files, skipped = _files_to_scan(paths)
    sites: list[Site] = []
    scanned = 0
    for full_path, shown_name in files:
        tree, problem = _parse(full_path, shown_name)
        if problem is not None:
            skipped.append(problem)
            continue
        try:
            file_sites, file_skipped = find_sites(tree, shown_name)
        except RecursionError:  # ast.unparse of a pathologically deep expression
            skipped.append(Skipped(shown_name, 0, "expressions nested too deeply to scan"))
            continue
        scanned += 1
        sites += file_sites
        skipped += file_skipped
    return ScanReport(tuple(sites), tuple(skipped), scanned)


def _files_to_scan(paths) -> tuple[list[tuple[str, str]], list[Skipped]]:
    """(full path, shown name) of each file to scan once, and what was skipped on the way."""
    files: list[tuple[str, str]] = []
    skipped: list[Skipped] = []
    seen: set[str] = set()
    for path in paths:
        path_files, path_skipped = _files_under(path)
        if len(paths) > 1:
            path_files = [(full, _under(path, shown)) for full, shown in path_files]
            path_skipped = [replace(item, file=_under(path, item.file)) for item in path_skipped]
        for full_path, shown in path_files:
            # The real path, so that dir, dir/sub and a symlink to a file count once.
            key = os.path.realpath(full_path)
            if key not in seen:
                seen.add(key)
                files.append((full_path, shown))
        skipped += [item for item in path_skipped if item not in skipped]
    return files, skipped


def _files_under(path: str) -> tuple[list[tuple[str, str]], list[Skipped]]:
    if os.path.isdir(path):
        return _python_files(path)
    problem = _file_problem(path)
    if problem:
        return [], [Skipped(path, 0, problem)]
    return [(path, path)], []


def _under(path: str, shown: str) -> str:
    """shown, a name relative to path, as a name that says which path it is under."""
    return os.path.join(path, shown) if os.path.isdir(path) else shown


def _python_files(root: str) -> tuple[list[tuple[str, str]], list[Skipped]]:
    """(full path, name relative to root) of each .py file to scan, in a stable order."""
    real_root = os.path.realpath(root)
    files: list[tuple[str, str]] = []
    skipped: list[Skipped] = []

    def unreadable_directory(error: OSError) -> None:
        shown = os.path.relpath(error.filename, root)
        skipped.append(Skipped(shown, 0, f"cannot read directory: {error.strerror}"))

    for directory, subdirectories, filenames in os.walk(root, onerror=unreadable_directory):
        subdirectories[:] = sorted(name for name in subdirectories
                                   if not _is_skipped_directory(os.path.join(directory, name)))
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            full_path = os.path.join(directory, name)
            shown = os.path.relpath(full_path, root)
            reason = _symlink_escape(full_path, real_root) or _file_problem(full_path)
            if reason:
                skipped.append(Skipped(shown, 0, reason))
            else:
                files.append((full_path, shown))
    return files, skipped


def _is_skipped_directory(path: str) -> bool:
    """Hidden directories, virtualenvs and installed packages are not the user's code."""
    name = os.path.basename(path)
    return (name.startswith(".") or name in SKIPPED_DIRECTORIES
            or os.path.exists(os.path.join(path, "pyvenv.cfg")))


def _symlink_escape(path: str, real_root: str) -> str | None:
    if os.path.islink(path):
        target = os.path.realpath(path)
        if os.path.commonpath([real_root, target]) != real_root:
            return "symlink to outside the scanned directory, not followed"
    return None


def _file_problem(path: str) -> str | None:
    try:
        info = os.stat(path)
    except OSError as error:
        return f"cannot read: {error.strerror}"
    # Opening a FIFO or a device named *.py would block or never end.
    if not stat.S_ISREG(info.st_mode):
        return "not a regular file"
    if info.st_size > MAX_FILE_BYTES:
        return f"larger than {MAX_FILE_BYTES:,} bytes"
    return None


def _parse(path: str, shown: str) -> tuple[ast.Module | None, Skipped | None]:
    """Parse one file, honouring its PEP 263 coding cookie, or say why not."""
    try:
        with open(path, "rb") as handle:
            source = handle.read()
    except OSError as error:
        return None, Skipped(shown, 0, f"cannot read: {error.strerror}")
    # Bytes, not text: compile() then decodes by the file's own coding cookie
    # or BOM, exactly as the interpreter would.
    try:
        return ast.parse(source, filename=shown), None
    except SyntaxError as error:
        where = f" (line {error.lineno})" if error.lineno else ""
        return None, Skipped(shown, 0, f"not valid Python: {error.msg}{where}")
    # ValueError: NUL bytes on 3.11. RecursionError and MemoryError: CPython's
    # parser raises them for absurdly deep nesting ("Parser stack overflowed").
    except (ValueError, RecursionError, MemoryError) as error:
        return None, Skipped(shown, 0, f"cannot parse: {error or type(error).__name__}")


def find_sites(tree: ast.Module, file: str) -> tuple[list[Site], list[Skipped]]:
    """The regex sites of one parsed file, and the calls found but not analysable."""
    return _SiteFinder(tree, file).collect(tree)


class _SiteFinder:
    """What one file binds (re's names, every other name, each node's parent),
    and the sites and skips collected from it."""

    def __init__(self, tree: ast.Module, file: str):
        self.file = file
        self.parents = {child: node for node in ast.walk(tree)
                        for child in ast.iter_child_nodes(node)}
        self.module_names, self.function_names, self.flag_names = _re_imports(tree)
        self.bindings = _bindings(tree)
        if not self.module_names and _reaches_re_by_star_import(tree, self.bindings):
            self.module_names = {"re"}
        self.sites: list[Site] = []
        self.skipped: list[Skipped] = []

    def collect(self, tree: ast.Module) -> tuple[list[Site], list[Skipped]]:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                function = self._re_function(node.func)
                if function is not None:
                    self._record(node, function)
        self.sites.sort(key=lambda site: (site.line, site.col))
        self.skipped.sort(key=lambda item: item.line)
        return self.sites, self.skipped

    def _re_function(self, func: ast.expr) -> str | None:
        """The re function a call targets (``re.search``, an alias, a from-import), or None."""
        if (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                and func.value.id in self.module_names and func.attr in RE_CALLS):
            return func.attr
        if isinstance(func, ast.Name):
            return self.function_names.get(func.id)
        return None

    def _record(self, call: ast.Call, function: str) -> None:
        written = ast.unparse(call.func)
        node = _argument(call, 0, "pattern")
        origin = ""
        if isinstance(node, ast.Name):
            value = self._constant_value(node)
            if value is not None:
                origin = f"pattern is {node.id}, bound at line {value.lineno}"
                node = value
        pattern, why_not = _literal_pattern(node)
        if why_not:
            self._skip(call, f"{written}: {why_not}")
            return
        flags, why_not = self._flags(call, function)
        if why_not:
            self._skip(call, f"{written}: {why_not}")
            return
        if function == "compile":
            modes, uses, note = self._compiled_modes(call)
        else:
            # Module-level functions take no pos or endpos.
            modes, note = (RE_CALLS[function].mode,), ""
            uses = ((written, RE_CALLS[function].shape),)
        note = "; ".join(part for part in (origin, note) if part)
        self.sites.append(Site(self.file, call.lineno, call.col_offset + 1, pattern, flags,
                               modes, written, note, node.lineno, uses))

    def _constant_value(self, name: ast.Name) -> ast.expr | None:
        """The literal a name holds, when the file binds it exactly once, by ``NAME = "..."``.

        One binding in the whole file and an assignment in a scope the use can see
        leave no other value the name could hold when the call runs; anything less
        certain (rebound, a parameter, a loop variable) is not resolved.
        """
        stores = self.bindings.get(name.id, [])
        if len(stores) != 1 or not isinstance(stores[0], ast.Name):
            return None
        statement = self.parents.get(stores[0])
        if not (isinstance(statement, ast.Assign) and statement.targets == [stores[0]]
                or isinstance(statement, ast.AnnAssign) and statement.target is stores[0]):
            return None
        if statement.value is None or not self._sees(name, statement):
            return None
        _, not_literal = _literal_pattern(statement.value)
        return None if not_literal else statement.value

    def _sees(self, use: ast.AST, statement: ast.stmt) -> bool:
        """Python scoping: a use sees its own scope and enclosing functions or the module,
        never an enclosing class body."""
        home = self._enclosing(statement, _SCOPES)
        scope = self._enclosing(use, _SCOPES)
        if scope is home:
            return True
        while scope is not None:
            scope = self._enclosing(scope, _SCOPES)
            if scope is home:
                return not isinstance(home, ast.ClassDef)
        return False

    def _skip(self, call: ast.Call, reason: str) -> None:
        self.skipped.append(Skipped(self.file, call.lineno, reason))

    def _flags(self, call: ast.Call, function: str) -> tuple[int, str | None]:
        if any(isinstance(arg, ast.Starred) for arg in call.args) or any(
                keyword.arg is None for keyword in call.keywords):
            return 0, "arguments passed through * or **, flags unknown"
        node = _argument(call, RE_CALLS[function].flags_at, "flags")
        value = 0 if node is None else self._flag_value(node)
        if value is None:
            return 0, f"flags are not a literal ({_shorten(ast.unparse(node))})"
        return value, None

    def _flag_value(self, node: ast.expr) -> int | None:
        """The int value of a flags expression made of re flag names, ints and |."""
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value & ~re.DEBUG
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            left, right = self._flag_value(node.left), self._flag_value(node.right)
            return None if left is None or right is None else left | right
        if isinstance(node, ast.Name):
            return self.flag_names.get(node.id)
        if isinstance(node, ast.Attribute) and node.attr in FLAG_VALUES:
            owner = node.value
            if isinstance(owner, ast.Attribute) and owner.attr == "RegexFlag":
                owner = owner.value
            if isinstance(owner, ast.Name) and owner.id in self.module_names:
                return FLAG_VALUES[node.attr]
        return None

    def _compiled_modes(self, call: ast.Call):
        """(modes, uses, note) of a compiled pattern, traced through the name it is bound to."""
        parent = self.parents.get(call)
        if (isinstance(parent, ast.Attribute) and parent.attr in PATTERN_METHODS
                and self._is_called(parent)):
            use = _use(parent.attr, self.parents[parent])
            return (PATTERN_METHODS[parent.attr].mode,), (use,), ""
        binding = self._binding(call)
        if binding is None:
            return MODES, UNTRACED_USES, ("compiled object is not bound to a name; its use "
                                          "was not traced, " + _ALL_MODES_NOTE)
        keys, scope, public = binding
        calls, escapes = self._method_calls(keys, scope)
        if escapes:
            return (MODES, UNTRACED_USES,
                    f"compiled object is passed on or stored, {_ALL_MODES_NOTE}")
        if not calls:
            return (MODES, UNTRACED_USES,
                    f"no method is called on it in this file, {_ALL_MODES_NOTE}")
        used_modes = {PATTERN_METHODS[method].mode for method, _, _ in calls}
        modes = tuple(mode for mode in MODES if mode in used_modes)
        uses = tuple(dict.fromkeys(_use(method, method_call) for method, _, method_call in calls))
        in_order = sorted({(method, line) for method, line, _ in calls},
                          key=lambda call_site: (call_site[1], call_site[0]))
        note = "used as " + ", ".join(f".{method} (line {line})" for method, line in in_order)
        if public:
            # Another module may call any method on it, fullmatch included, which can
            # hang where this file's own calls cannot: check every mode and shape.
            note += f"; uses from other modules are not traced, {_ALL_MODES_NOTE}"
            return MODES, uses + UNTRACED_USES, note
        return modes, uses, note

    def _binding(self, call: ast.Call):
        """For ``X = re.compile(...)``: (reference keys, scope to search, public module name?)."""
        statement = self.parents.get(call)
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
            target = statement.targets[0]
        elif isinstance(statement, ast.AnnAssign):
            target = statement.target
        else:
            return None
        scope = self._enclosing(statement, _SCOPES)
        if isinstance(target, ast.Name):
            name = target.id
            keys = {name}
            if isinstance(scope, ast.ClassDef):
                keys |= {f"self.{name}", f"cls.{name}", f"{scope.name}.{name}"}
            public = isinstance(scope, ast.Module) and not name.startswith("_")
            return keys, scope, public
        if (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                and target.value.id in ("self", "cls")):
            owner = self._enclosing(statement, (ast.ClassDef,)) or scope
            return {f"self.{target.attr}", f"cls.{target.attr}"}, owner, False
        return None

    def _method_calls(self, keys: set[str], scope: ast.AST):
        """(method, line, call) of each call on a bound compiled pattern, and whether it escapes.

        Nested functions are searched too, since they read the name from the
        enclosing scope; a shadowing rebinding there can only add a mode,
        never hide one, so the result errs on the side of checking more.
        """
        calls: list[tuple[str, int, ast.Call]] = []
        escapes = False
        for node in ast.walk(scope):
            if _reference_key(node) not in keys or not isinstance(node.ctx, ast.Load):
                continue
            parent = self.parents.get(node)
            if isinstance(parent, ast.Attribute) and parent.value is node:
                if parent.attr in PATTERN_METHODS and self._is_called(parent):
                    calls.append((parent.attr, node.lineno, self.parents[parent]))
                elif parent.attr not in DESCRIPTIVE_ATTRIBUTES:
                    escapes = True
            else:
                escapes = True
        return calls, escapes

    def _is_called(self, attribute: ast.Attribute) -> bool:
        caller = self.parents.get(attribute)
        return isinstance(caller, ast.Call) and caller.func is attribute

    def _enclosing(self, node: ast.AST, kinds):
        node = self.parents.get(node)
        while node is not None and not isinstance(node, kinds):
            node = self.parents.get(node)
        return node


def _use(method: str, call: ast.Call) -> tuple[str, str]:
    """(the use as written, its call shape) for one method call on a compiled pattern."""
    shape = PATTERN_METHODS[method].shape
    if shape in ("search", "match", "fullmatch") and _passes_position(call):
        return f".{method} with pos", f"{shape}_from"
    return f".{method}", shape


def _passes_position(call: ast.Call) -> bool:
    """Pattern.search(string, pos, endpos): anything past the string, or unknown, counts."""
    return (len(call.args) > 1 or any(isinstance(arg, ast.Starred) for arg in call.args)
            or any(keyword.arg in ("pos", "endpos", None) for keyword in call.keywords))


def _re_imports(tree: ast.Module) -> tuple[set[str], dict[str, str], dict[str, int]]:
    """Names this file gives to the re module, its functions and its flags.

    Imports anywhere in the file count, conditional ones included: a name
    that might be re is treated as re, so no call is missed.
    ``import regex as re`` binds "re" to another engine and is not counted.
    """
    modules: set[str] = set()
    functions: dict[str, str] = {}
    flags: dict[str, int] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules |= {alias.asname or alias.name for alias in node.names if alias.name == "re"}
        elif isinstance(node, ast.ImportFrom) and node.module == "re" and node.level == 0:
            for alias in node.names:
                _bind_from_import(alias, functions, flags)
    return modules, functions, flags


def _bind_from_import(alias: ast.alias, functions: dict[str, str], flags: dict[str, int]) -> None:
    if alias.name == "*":
        functions.update({name: name for name in RE_CALLS})
        flags.update(FLAG_VALUES)
    elif alias.name in RE_CALLS:
        functions[alias.asname or alias.name] = alias.name
    elif alias.name in FLAG_VALUES:
        flags[alias.asname or alias.name] = FLAG_VALUES[alias.name]


def _bindings(tree: ast.Module) -> dict[str, list[ast.AST]]:
    """Every node that binds each name anywhere in the file: assignments, parameters,
    imports, definitions. Counting all of them makes "bound once" a conservative test."""
    bindings: dict[str, list[ast.AST]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names = [node.id]
        elif isinstance(node, ast.arg):
            names = [node.arg]
        elif isinstance(node, ast.alias):
            names = [node.asname or node.name.split(".")[0]]
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names = [node.name]
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names = [node.name]
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            names = list(node.names)
        else:
            continue
        for name in names:
            bindings.setdefault(name, []).append(node)
    return bindings


def _reaches_re_by_star_import(tree: ast.Module, bindings: dict[str, list[ast.AST]]) -> bool:
    """True when ``re`` can only come from a ``from x import *``.

    Such a file calls re.compile with no import of its own (nltk's corpus readers
    do); a name re that the file never binds and a star import supplies is taken to
    be the re module, so those calls are not silently missed.
    """
    star = any(isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names)
               for node in ast.walk(tree))
    return star and "re" not in bindings


def _literal_pattern(node: ast.expr | None) -> tuple[str | None, str | None]:
    """(pattern, None) for a literal str pattern, else (None, why it was not analysed)."""
    if node is None or isinstance(node, ast.Starred):
        return None, "pattern not given literally"
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, None
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        return None, "bytes pattern; hangproof analyses str patterns only"
    # An f-string with no placeholders is a constant; one with any is built at run time.
    if isinstance(node, ast.JoinedStr) and all(
            isinstance(part, ast.Constant) for part in node.values):
        return "".join(part.value for part in node.values), None
    return None, f"pattern is not a literal ({_shorten(ast.unparse(node))})"


def _argument(call: ast.Call, position: int, keyword: str) -> ast.expr | None:
    for item in call.keywords:
        if item.arg == keyword:
            return item.value
    if position < len(call.args):
        return call.args[position]
    return None


def _reference_key(node: ast.AST) -> str | None:
    """"X" for a name, "owner.X" for an attribute of a name; what a binding is looked up by."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return None


def _shorten(source: str, limit: int = 60) -> str:
    return source if len(source) <= limit else source[:limit] + "..."
