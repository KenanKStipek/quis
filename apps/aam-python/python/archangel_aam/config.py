"""AAM configuration (docs/aam-plugin.md §7): one schema for every implementation.

File `$XDG_CONFIG_HOME/quis/config.yaml`, else `~/.config/quis/config.yaml`, or the one `QUIS_CONFIG` names (the
`quis` binary's config, decided 2026-10-02); precedence flags > env (`QUIS_*`) > file > defaults.
The file holds no secrets beyond the custom terms the user chooses to list; AAM never
writes values back into it.
"""

from __future__ import annotations

import dataclasses
import logging
import os
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

FAIL_MODES = ("closed", "open")
JUDGE_TOOLS = ("mcp", "all", "none")
TOOL_CALL_RESTORE = ("all", "prose_only")  # restore.tool_calls and restore.categories values (§4.5, §7)
EGRESS_GUARDS = ("ask", "deny", "off")  # egress_guard (§7): quis and aam-pi act on it, this package only checks it
_CATEGORY_RE = re.compile(r"[A-Z][A-Z0-9_]*")
DEFAULT_RELATIVE = Path(".config/quis/config.yaml")  # under $HOME
XDG_RELATIVE = Path("quis/config.yaml")  # under $XDG_CONFIG_HOME


class ConfigError(ValueError):
    """An invalid config. `problems` names fields and rules — never a value, and never a key the user wrote
    (a custom term typed as a key by mistake would be echoed). Integrations fail closed on it (§6)."""

    def __init__(self, *problems: str) -> None:
        self.problems: tuple[str, ...] = tuple(problems) or ("invalid configuration",)
        super().__init__("; ".join(self.problems))


@dataclass(frozen=True)
class CustomTerm:
    value: str = field(repr=False)  # the user's literal — never shown in logs
    category: str


# Hybrid mode (docs/aam-plugin.md §1): with remote.url set, judge locally, then send the locally cleaned text to the
# hosted gate. The rules and their wording are Rust's (quis `config.rs`; conformance/aam/hybrid.json config_cases).
HYBRID_POLICIES = ("aam.user", "aam.document")  # the built-in policies that obfuscate sensitive data locally
DEFAULT_REMOTE_TIMEOUT_MS = 5_000
REMOTE_TIMEOUT_MS_RANGE = (100, 60_000)
REMOTE_URL_RULE = ("must be an https:// URL (http:// only to this machine) with a host and no user name, password, "
                   "query or fragment")
_IPV4_LOOPBACK = re.compile(r"127(?:\.(?:0|[1-9][0-9]{0,2})){3}")  # 127.0.0.0/8, no leading zeros (as Rust parses it)


def remote_url_ok(url: str) -> bool:
    """Whether `url` may be the hosted gate: `https://`, or `http://` to this machine (localhost, 127.0.0.0/8, [::1]);
    a host and an optional port; no user name or password, query, fragment, whitespace or control character."""
    lower = url.lower()
    if lower.startswith("https://"):
        rest, tls = url[8:], True
    elif lower.startswith("http://"):
        rest, tls = url[7:], False
    else:
        return False
    if any(c in "?#" or c.isspace() or ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in url):
        return False
    authority = rest.split("/", 1)[0]
    if not authority or "@" in authority:
        return False
    port: str | None
    if authority.startswith("["):
        host, bracket, after = authority[1:].partition("]")
        if not bracket or (after and not after.startswith(":")):
            return False
        port = after[1:] if after else None
    else:
        host, colon, port_text = authority.partition(":")
        port = port_text if colon else None
    port_ok = port is None or (port.isascii() and port.isdigit() and 0 < int(port) < 65536)
    if not host or not port_ok:
        return False
    loopback = host.lower() == "localhost" or host == "::1" or (
        _IPV4_LOOPBACK.fullmatch(host) is not None and all(int(o) < 256 for o in host.split(".")))
    return tls or loopback


class Secret:
    """A value that is never shown: not by `repr`, `str` or format, not pickled, and `copy`/`deepcopy` (so
    `dataclasses.asdict`) give this same holder back, never the value. `reveal()` is the one way to it."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret(<hidden>)"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return repr(self)

    def __copy__(self) -> Secret:
        return self

    def __deepcopy__(self, memo: dict) -> Secret:
        return self

    def __reduce__(self) -> Any:
        raise TypeError("a Secret is not pickled")

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and other._value == self._value

    def __hash__(self) -> int:
        return hash(Secret)


@dataclass(frozen=True)
class RemoteConfig:
    """The hosted gate (hybrid mode). `api_key` is read from the variable `api_key_env` names, in the environment the
    loader is given, when `url` is set; held in a `Secret`, so neither `repr` nor `dataclasses.asdict` shows it; never
    compared."""

    url: str | None = None
    api_key_env: str = "QUIS_API_KEY"
    timeout_ms: int = DEFAULT_REMOTE_TIMEOUT_MS
    sync: bool = True
    api_key: Secret | None = field(default=None, repr=False, compare=False)


# judgment_memory (`docs/aam-plugin.md` §6): parsed and checked as in quis and TypeScript, before this
# package's store exists (conformance/aam/config_file.json judgment_memory_cases).
MEMORY_TTL_DAYS_RANGE = (1, 365)
MEMORY_MAX_BYTES_RANGE = (1 << 20, 16 << 30)


@dataclass(frozen=True)
class JudgmentMemoryConfig:
    """`judgment_memory`: `enabled` None (unset) lets each integration decide (off for this library); `dir` an absolute
    path (QUIS_JUDGMENT_MEMORY_DIR wins); `ttl_days` 1-365; `max_bytes` 1 MiB-16 GiB."""

    enabled: bool | None = None
    dir: str | None = None
    ttl_days: int = 30
    max_bytes: int = 256 * 1024 * 1024


@dataclass(frozen=True)
class AamConfig:
    policy_user: str = "aam.user"
    policy_document: str = "aam.document"
    judge_system: bool = False
    judge_tools: str = "mcp"  # which tool definitions are judged (§5): mcp | all | none
    fail_mode: str = "closed"
    # §4.5 taint: after an injection signal in a judged document, no SECRET restores into tool-call arguments
    # for the rest of the session (`restore.taint`, QUIS_RESTORE_TAINT). Taint does not stop an agent with a shell.
    restore_taint: bool = True
    # §4.5 per-category tool-call restore: `restore.tool_calls` is the mode of every category (QUIS_RESTORE_TOOL_CALLS),
    # `restore.categories` overrides it per category, as (category, mode) pairs. `prose_only` restores a category's
    # placeholders in prose but never inside tool-call arguments; prose restore is unaffected either way.
    restore_tool_calls: str = "all"
    restore_categories: tuple[tuple[str, str], ...] = ()
    # `names` (QUIS_NAMES): personal names (`sensitive.person`, PERSON placeholders) — an experimental opt-in,
    # off by default; on, every policy runs with gate-core's `signals.names: on`, as measured.
    names: bool = False

    def tool_call_mode(self, category: str) -> str:
        """`all` or `prose_only`: whether `category`'s placeholders are restored into tool-call arguments."""
        return dict(self.restore_categories).get(category, self.restore_tool_calls)
    custom_terms: tuple[CustomTerm, ...] = ()
    remote: RemoteConfig = RemoteConfig()
    # The named `custom_terms` sets (every one but `default`), parsed and checked so a shared config works everywhere,
    # never applied here: they apply only in quis, where a circuit names them. As (name, terms) pairs.
    named_term_sets: tuple[tuple[str, tuple[CustomTerm, ...]], ...] = ()
    # What the configuration leaves unapplied here, in counts (never a term).
    warnings: tuple[str, ...] = ()
    judgment_memory: JudgmentMemoryConfig = JudgmentMemoryConfig()
    # `activity.local`: whether quis counts its own work on this machine. Read so that one file works everywhere; this
    # library never records.
    activity_local: bool = True
    # `egress_guard` (QUIS_EGRESS_GUARD): whether a person is asked before a real SECRET goes into a tool call that may
    # send it off this computer. Read so that one file works everywhere; this library never asks.
    egress_guard: str = "ask"

    @property
    def terms(self) -> tuple[tuple[str, str], ...]:
        return tuple((t.value, t.category) for t in self.custom_terms)


def _bool(value: Any, where: str, *, empty_is_false: bool = True) -> bool:
    if isinstance(value, bool):
        return value
    falsy = ("0", "false", "no", "off", "") if empty_is_false else ("0", "false", "no", "off")
    if isinstance(value, str) and value.strip().lower() in ("1", "true", "yes", "on"):
        return True
    if isinstance(value, str) and value.strip().lower() in falsy:
        return False
    raise ConfigError(f"{where}: expected a boolean")


class _Yaml12Loader(yaml.SafeLoader):
    """PyYAML's safe loader with the YAML 1.2 core schema, as Rust (serde_yaml) and TypeScript (yaml) read the file
    (conformance/aam/config_file.json). Plain scalars resolve to null (~, null, empty), a boolean (true/True/TRUE,
    false/False/FALSE), an integer ([-+]?[0-9]+, 0o…, 0x…) or a float, and everything else is a string as written.
    None of YAML 1.1's readings remain: yes/no/on/off, sexagesimal 1:20, 1_000, dates, the `=` value tag and `<<`
    merge keys are strings (a `<<` key is then an unknown key, as in Rust and TypeScript)."""


_CORE_TAGS = {
    "tag:yaml.org,2002:null": (r"~|null|Null|NULL|", ["~", "n", "N", ""]),
    "tag:yaml.org,2002:bool": (r"true|True|TRUE|false|False|FALSE", list("tTfF")),
    "tag:yaml.org,2002:int": (r"[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+", list("-+0123456789")),
    "tag:yaml.org,2002:float": (
        r"[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?|[-+]?\.(?:inf|Inf|INF)|\.nan|\.NaN|\.NAN",
        list("-+.0123456789"),
    ),
}
_YAML_11_ONLY = {"tag:yaml.org,2002:timestamp", "tag:yaml.org,2002:value", "tag:yaml.org,2002:merge"}
_Yaml12Loader.yaml_implicit_resolvers = {
    first: [(tag, regexp) for tag, regexp in resolvers if tag not in _CORE_TAGS and tag not in _YAML_11_ONLY]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
for _tag, (_pattern, _first) in _CORE_TAGS.items():
    _Yaml12Loader.add_implicit_resolver(_tag, re.compile(f"^(?:{_pattern})$"), _first)


def _core_int(loader: yaml.SafeLoader, node: yaml.Node) -> int:
    text = loader.construct_scalar(node)  # type: ignore[arg-type]
    assert isinstance(text, str)
    if text.startswith(("0o", "0x")):
        return int(text[2:], 8 if text[1] == "o" else 16)
    return int(text, 10)  # 0777 is 777: YAML 1.2 has no leading-zero octal


def _core_float(loader: yaml.SafeLoader, node: yaml.Node) -> float:
    text = loader.construct_scalar(node)  # type: ignore[arg-type]
    assert isinstance(text, str)
    lowered = text.lower()
    if lowered.endswith(".inf"):
        return float("-inf") if lowered.startswith("-") else float("inf")
    return float("nan") if lowered == ".nan" else float(text)


_Yaml12Loader.add_constructor("tag:yaml.org,2002:int", _core_int)
_Yaml12Loader.add_constructor("tag:yaml.org,2002:float", _core_float)


def _unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
    """A mapping whose keys each appear once, as Rust (serde_yaml) and TypeScript (yaml, uniqueKeys) read it: PyYAML
    keeps the last of two equal keys, so a second `default:` under custom_terms would drop the first list's terms. The
    error quotes no key (the file may hold custom terms)."""
    seen: list[Any] = []
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if any(type(key) is type(k) and key == k for k in seen):
            raise yaml.constructor.ConstructorError(None, None, "a key appears twice in a mapping", None)
        seen.append(key)
    return loader.construct_mapping(node, deep=deep)


_Yaml12Loader.add_constructor("tag:yaml.org,2002:map", _unique_mapping)


def _file_bool(value: Any, where: str) -> bool:
    """A boolean in the config file is a YAML 1.2 boolean, as in Rust and TypeScript
    (conformance/aam/config_file.json): a string, quoted or not, a number, or no value (empty, ~, null) is a problem."""
    if isinstance(value, bool):
        return value
    raise ConfigError(f"{where}: expected a boolean")


def _taint(value: Any, where: str) -> bool:
    """restore.taint: an empty string is not false — it would switch a security default off by accident."""
    return _bool(value, where, empty_is_false=False)


def _str(value: Any, where: str) -> str:
    if value is None or isinstance(value, (bool, int, float)):
        # YAML 1.2 core read the unquoted value as null, a boolean or a number (never quoted back: §6).
        raise ConfigError(f"{where}: expected a string; YAML reads this unquoted value as a null, boolean or number, "
                          "so put it in quotes")
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where}: expected a non-empty string")
    return value  # never trimmed: as in Rust and TypeScript, " closed" is not "closed"


def _take(problems: list[str], fallback: Any, check: Any, *args: Any) -> Any:
    """Run one check; on ConfigError record its problems and use `fallback`, so every problem is listed."""
    try:
        return check(*args)
    except ConfigError as exc:
        problems.extend(exc.problems)
        return fallback


def _unknown_keys(mapping: Mapping[Any, Any], allowed: tuple[str, ...], where: str, problems: list[str]) -> None:
    """Unknown keys are a problem at every level, as in Rust and TypeScript: counted, never named (a key the user
    wrote may be a custom term)."""
    unknown = set(mapping) - set(allowed)
    if unknown:
        problems.append(f"unknown {where} keys ({len(unknown)}); allowed: {', '.join(allowed)}")


MAX_EXCLUDE_DIRS = 64
MAX_EXCLUDE_DIR_BYTES = 1024


def _claude_code(value: Any, problems: list[str]) -> None:
    """claude_code.exclude_dirs: where quis's Claude Code plugin stands aside. Checked here, so one file works
    everywhere, and never applied: absolute paths (starting with /), at most 64, each at most 1,024 UTF-8 bytes with
    no control character. An empty section, or a null list, is none. Entries are named by position, never by value."""
    if value is None:
        return
    if not isinstance(value, Mapping):
        problems.append("claude_code: expected a mapping")
        return
    _unknown_keys(value, ("exclude_dirs",), "claude_code", problems)
    dirs = value.get("exclude_dirs")
    if dirs is None:
        return
    if not isinstance(dirs, list):
        problems.append("claude_code.exclude_dirs: expected a list of absolute paths")
        return
    if len(dirs) > MAX_EXCLUDE_DIRS:
        problems.append(f"claude_code.exclude_dirs holds {len(dirs)} folders; at most {MAX_EXCLUDE_DIRS}")
        return
    for i, d in enumerate(dirs):
        if not (isinstance(d, str) and d.startswith("/") and len(d.encode("utf-8")) <= MAX_EXCLUDE_DIR_BYTES
                and not any(unicodedata.category(c) == "Cc" for c in d)):
            problems.append(f"claude_code.exclude_dirs[{i}] must be an absolute path (starting with /) of at most "
                            f"{MAX_EXCLUDE_DIR_BYTES} bytes, with no control character")
        elif not _exclude_dir_components(d):
            problems.append(f"claude_code.exclude_dirs[{i}] is the whole disk; name the folders to exclude")


def _exclude_dir_components(path: str) -> list[str]:
    """An exclusion's path components as every port reads them: `.` and empty ones dropped, `..` taken back."""
    parts: list[str] = []
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
        else:
            parts.append(part)
    return parts


def _timeout_ms(value: Any) -> int:
    """remote.timeout_ms: a YAML integer, not a quoted string, a float or a boolean."""
    low, high = REMOTE_TIMEOUT_MS_RANGE
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ConfigError(f"remote.timeout_ms must be a whole number of milliseconds from {low} to {high}")
    return value


def _whole(value: Any, where: str, unit: str, bounds: tuple[int, int]) -> int:
    """A YAML integer within `bounds`: not a quoted string, a float or a boolean."""
    low, high = bounds
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ConfigError(f"{where} must be a whole number of {unit} from {low} to {high}")
    return value


def _memory_dir(value: Any, where: str) -> str:
    text = _str(value, where)
    if not text.startswith("/") or "\0" in text:
        raise ConfigError(f"{where} must be an absolute path")
    return text


def _memory(value: Any, base: JudgmentMemoryConfig, boolean: Any, problems: list[str]) -> JudgmentMemoryConfig:
    if value is None:  # an empty section is no section
        return base
    if not isinstance(value, Mapping):
        problems.append("judgment_memory: expected a mapping")
        return base
    _unknown_keys(value, ("enabled", "dir", "ttl_days", "max_bytes"), "judgment_memory", problems)
    enabled, dir_, ttl, cap = base.enabled, base.dir, base.ttl_days, base.max_bytes
    if "enabled" in value:
        enabled = _take(problems, base.enabled, boolean, value["enabled"], "judgment_memory.enabled")
    if "dir" in value:
        dir_ = _take(problems, base.dir, _memory_dir, value["dir"], "judgment_memory.dir")
    if "ttl_days" in value:
        ttl = _take(problems, base.ttl_days, _whole, value["ttl_days"], "judgment_memory.ttl_days", "days",
                    MEMORY_TTL_DAYS_RANGE)
    if "max_bytes" in value:
        cap = _take(problems, base.max_bytes, _whole, value["max_bytes"], "judgment_memory.max_bytes", "bytes",
                    MEMORY_MAX_BYTES_RANGE)
    return JudgmentMemoryConfig(enabled=enabled, dir=dir_, ttl_days=ttl, max_bytes=cap)


def _activity(value: Any, base: bool, boolean: Any, problems: list[str]) -> bool:
    if value is None:  # an empty section is no section
        return base
    if not isinstance(value, Mapping):
        problems.append("activity: expected a mapping")
        return base
    _unknown_keys(value, ("local",), "activity", problems)
    return _take(problems, base, boolean, value["local"], "activity.local") if "local" in value else base


def _tool_call_mode(value: Any, where: str) -> str:
    if value not in TOOL_CALL_RESTORE:  # exact: no case folding or trimming, like every implementation
        raise ConfigError(f"{where}: expected 'all' or 'prose_only'")
    return value


def _categories(value: Any, problems: list[str]) -> tuple[tuple[str, str], ...]:
    """restore.categories: category -> mode. Entries are named by position — keys are the user's words."""
    if value is None:
        return ()
    if not isinstance(value, Mapping):
        problems.append("restore.categories: expected a mapping")
        return ()
    out = []
    for i, (category, mode) in enumerate(value.items(), 1):
        ok = True
        if not isinstance(category, str) or not _CATEGORY_RE.fullmatch(category):
            problems.append(f"restore.categories key #{i} must match [A-Z][A-Z0-9_]* (e.g. SECRET)")
            ok = False
        mode = _take(problems, None, _tool_call_mode, mode, f"restore.categories entry #{i}")
        if ok and mode is not None:
            out.append((category, mode))
    return tuple(out)


# Named `custom_terms` sets (docs/aam-plugin.md §7): a name is [a-z0-9][a-z0-9._-], at most 64 bytes; at most 32 sets
# (`default` included); a named set keeps gate-core's term limits, as in quis.
_SET_NAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
MAX_TERM_SETS = 32
_MAX_SET_TERMS = 1000
_MAX_SET_TERM_BYTES = 256
# gate-core's MAX_NORMALIZED_TERM_BYTES and TERM_EXPANDS_PROBLEM: the most bytes a custom term may take once
# NFKC-normalised, the form the engine matches, in every port and on the hosted gate (conformance/aam/config_file.json
# `term_length_cases`).
MAX_NORMALIZED_TERM_BYTES = 1024
TERM_EXPANDS_PROBLEM = "is over 1,024 bytes once NFKC-normalised (terms are matched in that form)"


def term_expands_too_far(value: str) -> bool:
    """Whether a term is past MAX_NORMALIZED_TERM_BYTES once NFKC-normalised."""
    return len(unicodedata.normalize("NFKC", value).encode("utf-8", "surrogatepass")) > MAX_NORMALIZED_TERM_BYTES


def term_set_warnings(sets: tuple[tuple[str, tuple[CustomTerm, ...]], ...]) -> tuple[str, ...]:
    """What Python says of named sets (counts only): it runs no circuits."""
    if not sets:
        return ()
    terms = sum(len(t) for _, t in sets)
    noun, verb = ("named term set", "applies") if len(sets) == 1 else ("named term sets", "apply")
    warning = (f"custom_terms: {len(sets)} {noun} ({terms} {'term' if terms == 1 else 'terms'}) {verb} only in quis "
               "with a circuit; ignored here")
    return (warning,)


def _term_list(value: Any, at: str, problems: list[str]) -> tuple[CustomTerm, ...]:
    if not isinstance(value, list):
        problems.append(f"{at}: expected a list")
        return ()
    out = []
    for i, item in enumerate(value):
        if not isinstance(item, Mapping) or "value" not in item or "category" not in item:
            problems.append(f"{at}[{i}]: expected {{ value, category }}")
            continue
        _unknown_keys(item, ("value", "category"), f"{at}[{i}]", problems)
        category = _take(problems, None, _str, item["category"], f"{at}[{i}].category")
        if category is not None and not _CATEGORY_RE.fullmatch(category):  # the placeholder prefix (§4.1)
            problems.append(f"{at}[{i}].category: must match ^[A-Z][A-Z0-9_]*$, like CODENAME or API_KEY")
            category = None
        elif category is not None and len(category) > _MAX_SET_TERM_BYTES:
            # gate-core's limit, in every form: a longer category's names could not be told from a planted word, which
            # the session ignores past it (categories are ASCII: characters are bytes).
            problems.append(f"{at}[{i}].category is over {_MAX_SET_TERM_BYTES} bytes")
            category = None
        value_ = _take(problems, None, _str, item["value"], f"{at}[{i}].value")
        if value_ is not None and value_ != value_.strip(" \t"):
            # Never trimmed silently: the engine matches the term exactly.
            problems.append(f"{at}[{i}].value has surrounding whitespace; remove it (terms are matched exactly)")
            value_ = None
        elif value_ is not None and term_expands_too_far(value_):
            # gate-core's cap, in every port and on the hosted gate: the engine compiles the normalised form, which a
            # few compatibility characters make far longer.
            problems.append(f"{at}[{i}].value {TERM_EXPANDS_PROBLEM}")
            value_ = None
        if category is not None and value_ is not None:
            out.append(CustomTerm(value_, category))
    return tuple(out)


def _terms(value: Any, problems: list[str]) -> tuple[tuple[CustomTerm, ...], tuple[tuple[str, tuple[CustomTerm, ...]], ...]]:
    """`custom_terms`: a list (the set `default`), or a mapping of named lists, `default` among them. Returns the
    terms applied (`default`) and the named sets."""
    if value is None:
        return (), ()
    if isinstance(value, list):
        return _term_list(value, "custom_terms", problems), ()
    if not isinstance(value, Mapping):
        problems.append("custom_terms: expected a list of { value, category }, or a mapping of named lists")
        return (), ()
    if len(value) > MAX_TERM_SETS:
        problems.append(f"custom_terms holds {len(value)} sets; at most {MAX_TERM_SETS}")
    applied: tuple[CustomTerm, ...] = ()
    named = []
    for i, (name, terms) in enumerate(value.items()):
        # A name is printed only once it passes: it is the user's word.
        if not isinstance(name, str) or not _SET_NAME_RE.fullmatch(name):
            problems.append(f"custom_terms set #{i + 1}: a name is [a-z0-9][a-z0-9._-], at most 64 bytes")
            continue
        parsed = _term_list(terms, f"custom_terms.{name}", problems)
        if name == "default":
            applied = parsed
            continue
        if isinstance(terms, list) and len(terms) > _MAX_SET_TERMS:
            problems.append(f"custom_terms.{name} holds {len(terms)} terms; at most {_MAX_SET_TERMS}")
        for j, t in enumerate(parsed):
            if len(t.value.encode("utf-8")) > _MAX_SET_TERM_BYTES:
                problems.append(f"custom_terms.{name}[{j}].value is over {_MAX_SET_TERM_BYTES} bytes")
        named.append((name, parsed))
    return applied, tuple(named)


# The config file's top-level keys this port reads (conformance/aam/config_file.json `top_level_keys.shared`).
FILE_KEYS = ("policies", "judge_system", "judge_tools", "fail_mode", "restore", "custom_terms", "names", "remote",
             "judgment_memory", "claude_code", "activity", "egress_guard")


def _from_mapping(data: Mapping[str, Any], base: AamConfig, problems: list[str], *, file: bool = False) -> AamConfig:
    """One layer over `base`. Problems are appended to `problems`; the returned config is only meaningful
    when none were found. `file`: the config file's layer, whose booleans must be YAML booleans (the env
    and flags layers take strings)."""
    boolean = _file_bool if file else _bool
    taint = _file_bool if file else _taint
    _unknown_keys(data, FILE_KEYS, "config", problems)
    _claude_code(data.get("claude_code"), problems)
    policies = data.get("policies") or {}
    if not isinstance(policies, Mapping):
        problems.append("policies: expected a mapping")
        policies = {}
    _unknown_keys(policies, ("user", "document"), "policies", problems)
    remote = data.get("remote")
    remote_cfg = base.remote
    if remote is not None:
        if not isinstance(remote, Mapping):
            problems.append("remote: expected a mapping")
        else:
            _unknown_keys(remote, ("url", "api_key_env", "timeout_ms", "sync"), "remote", problems)
            url = remote_cfg.url
            if remote.get("url") is not None:  # null is "unset"
                url = _take(problems, None, _str, remote["url"], "remote.url")
                if url is not None and not remote_url_ok(url):
                    problems.append(f"remote.url {REMOTE_URL_RULE}")
                    url = None
            timeout_ms = remote_cfg.timeout_ms
            if "timeout_ms" in remote:
                timeout_ms = _take(problems, remote_cfg.timeout_ms, _timeout_ms, remote["timeout_ms"])
            sync = remote_cfg.sync
            if "sync" in remote:
                sync = _take(problems, remote_cfg.sync, boolean, remote["sync"], "remote.sync")
            remote_cfg = RemoteConfig(
                url=url,
                api_key_env=_take(problems, remote_cfg.api_key_env, _str,
                                  remote.get("api_key_env", remote_cfg.api_key_env), "remote.api_key_env"),
                timeout_ms=timeout_ms,
                sync=sync,
            )
    restore = data.get("restore")
    restore_taint = base.restore_taint
    restore_tool_calls = base.restore_tool_calls
    restore_categories = base.restore_categories
    if restore is not None:
        if not isinstance(restore, Mapping):
            problems.append("restore: expected a mapping")
        else:
            _unknown_keys(restore, ("tool_calls", "categories", "taint"), "restore", problems)
            if "tool_calls" in restore:
                restore_tool_calls = _take(problems, base.restore_tool_calls, _tool_call_mode, restore["tool_calls"],
                                           "restore.tool_calls")
            if "categories" in restore:
                restore_categories = _categories(restore["categories"], problems)
            if "taint" in restore:
                restore_taint = _take(problems, base.restore_taint, taint, restore["taint"], "restore.taint")
    fail_mode = _take(problems, base.fail_mode, _str, data.get("fail_mode", base.fail_mode), "fail_mode")
    if fail_mode not in FAIL_MODES:
        problems.append("fail_mode: expected 'closed' or 'open'")
        fail_mode = base.fail_mode
    terms = _terms(data["custom_terms"], problems) if "custom_terms" in data else None
    judge_tools = _take(problems, base.judge_tools, _str, data.get("judge_tools", base.judge_tools), "judge_tools")
    if judge_tools not in JUDGE_TOOLS:
        problems.append("judge_tools: expected 'mcp', 'all' or 'none'")
        judge_tools = base.judge_tools
    egress_guard = _take(problems, base.egress_guard, _str, data.get("egress_guard", base.egress_guard), "egress_guard")
    if egress_guard not in EGRESS_GUARDS:
        problems.append("egress_guard: expected 'ask', 'deny' or 'off'")
        egress_guard = base.egress_guard
    return AamConfig(
        policy_user=_take(problems, base.policy_user, _str, policies.get("user", base.policy_user), "policies.user"),
        policy_document=_take(problems, base.policy_document, _str,
                              policies.get("document", base.policy_document), "policies.document"),
        judge_system=_take(problems, base.judge_system, boolean, data.get("judge_system", base.judge_system),
                           "judge_system"),
        judge_tools=judge_tools,
        fail_mode=fail_mode,
        restore_taint=restore_taint,
        restore_tool_calls=restore_tool_calls,
        restore_categories=restore_categories,
        names=_take(problems, base.names, boolean, data.get("names", base.names), "names"),
        custom_terms=terms[0] if terms is not None else base.custom_terms,
        named_term_sets=terms[1] if terms is not None else base.named_term_sets,
        remote=remote_cfg,
        judgment_memory=_memory(data.get("judgment_memory"), base.judgment_memory, boolean, problems),
        egress_guard=egress_guard,
        activity_local=_activity(data.get("activity"), base.activity_local, boolean, problems),
    )


# The environment layer, one schema in every implementation (conformance/aam/config_env.json): an empty variable is
# unset, so the file (or the default) decides, and every problem names the variable, never its value.
# Booleans: case-insensitive true/1/yes and false/0/no, no trimming (QUIS_NAMES's rule, for every boolean).
_ENV_BOOL = {"true": True, "1": True, "yes": True, "false": False, "0": False, "no": False}
_ENV_BOOLEANS = {"QUIS_JUDGE_SYSTEM": ("judge_system",), "QUIS_NAMES": ("names",), "QUIS_RESTORE_TAINT": ("restore", "taint")}
# Enumerations: exact, no case folding or trimming.
_ENV_ENUMS = {
    "QUIS_JUDGE_TOOLS": (("judge_tools",), JUDGE_TOOLS, "mcp, all or none"),
    "QUIS_FAIL_MODE": (("fail_mode",), FAIL_MODES, "closed or open"),
    "QUIS_RESTORE_TOOL_CALLS": (("restore", "tool_calls"), TOOL_CALL_RESTORE, "all or prose_only"),
    "QUIS_EGRESS_GUARD": (("egress_guard",), EGRESS_GUARDS, "ask, deny or off"),
}
# Strings: taken as written.
_ENV_STRINGS = {"QUIS_POLICY_USER": ("policies", "user"), "QUIS_POLICY_DOCUMENT": ("policies", "document"),
                "QUIS_REMOTE_API_KEY_ENV": ("remote", "api_key_env")}
# Refused whenever set. Custom terms never come from the environment: it reaches the processes quis starts, such as
# the tool `quis run` runs, so the terms would be exposed to the very tool they are kept from.
_ENV_REFUSED = {
    "QUIS_CUSTOM_TERMS": "QUIS_CUSTOM_TERMS is set, but custom terms belong in the config file (environment variables "
                         "reach the processes quis starts)",
    # Renamed to QUIS_POLICY_* (as in Rust and TypeScript): an old name is never silently ignored.
    "QUIS_POLICIES_USER": "QUIS_POLICIES_USER is no longer read; use QUIS_POLICY_USER",
    "QUIS_POLICIES_DOCUMENT": "QUIS_POLICIES_DOCUMENT is no longer read; use QUIS_POLICY_DOCUMENT",
}


def _env_layer(env: Mapping[str, str], problems: list[str]) -> dict[str, Any]:
    """The `QUIS_*` variables as a layer with the file's keys, its values already checked."""
    layer: dict[str, Any] = {}

    def put(path: tuple[str, ...], value: Any) -> None:
        *parents, key = path
        node = layer
        for parent in parents:
            node = node.setdefault(parent, {})
        node[key] = value

    for name, path in _ENV_BOOLEANS.items():
        if value := env.get(name):
            if value.lower() in _ENV_BOOL:
                put(path, _ENV_BOOL[value.lower()])
            else:
                problems.append(f"{name} must be true, false, 1, 0, yes or no")
    for name, (path, allowed, words) in _ENV_ENUMS.items():
        if value := env.get(name):
            if value in allowed:
                put(path, value)
            else:
                problems.append(f"{name} must be {words}")
    for name, path in _ENV_STRINGS.items():
        if value := env.get(name):
            put(path, value)
    # Paths (judgment memory): absolute, taken as written.
    if memory_dir := env.get("QUIS_JUDGMENT_MEMORY_DIR"):
        if memory_dir.startswith("/"):
            put(("judgment_memory", "dir"), memory_dir)
        else:
            problems.append("QUIS_JUDGMENT_MEMORY_DIR must be an absolute path")
    if url := env.get("QUIS_REMOTE_URL"):
        # Named by the variable, never quoting the value.
        if remote_url_ok(url):
            put(("remote", "url"), url)
        else:
            problems.append(f"QUIS_REMOTE_URL {REMOTE_URL_RULE}")
    problems.extend(problem for name, problem in _ENV_REFUSED.items() if env.get(name))
    return layer


log = logging.getLogger("archangel_aam")
_NO_HOME = ("no home directory (HOME is empty or unset, and the user database has none for this user), so no default "
            "config file is read; set QUIS_CONFIG or XDG_CONFIG_HOME")
_no_home_said = False


def _system_home() -> str | None:
    """The effective user's home directory from the user database (the passwd entry), if it has one."""
    try:
        import pwd

        return pwd.getpwuid(os.geteuid()).pw_dir or None
    except (ImportError, KeyError, OSError):
        return None


def default_config_path(env: Mapping[str, str]) -> Path | None:
    """`$XDG_CONFIG_HOME/quis/config.yaml`, else `~/.config/quis/config.yaml`, as in Rust and TypeScript
    (conformance/aam/config_env.json path_cases): an empty variable is unset, and a relative `XDG_CONFIG_HOME` is
    used as written (relative to the working directory), never skipped for `~/.config`. `~` is `env`'s HOME, else
    (empty or unset) the user-database home — never the process HOME — so a missing HOME never silently drops the
    user's custom terms. None: there is no default location."""
    xdg = env.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / XDG_RELATIVE
    home = env.get("HOME") or _system_home()
    return Path(home) / DEFAULT_RELATIVE if home else None


def _read_config_file(file_path: Path) -> str | None:
    """The config file's text, or None when nothing is there. As in Rust and TypeScript, only "no such file" means
    missing: any other failure (permissions, a directory, a path under a regular file) or a symbolic link to nothing
    is a problem, never a fall-back to defaults, which would drop the user's custom terms (§6)."""
    try:
        return file_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        if not file_path.is_symlink():
            return None
        problem = "the config file is a symlink to nothing"  # e.g. a dotfiles link whose target is not mounted
    except OSError as e:
        problem = f"the config file cannot be read ({e.strerror or type(e).__name__})"
    except UnicodeDecodeError:
        problem = "the config file cannot be read (not UTF-8)"
    # Raised outside the handler, so the error (its path, or the bytes it could not decode) is not kept.
    raise ConfigError(problem)


def load_config(
    path: str | os.PathLike[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    overrides: Mapping[str, Any] | None = None,
) -> AamConfig:
    """Load the config. `overrides` is the "flags" layer and takes the same keys as the file
    (`{"fail_mode": "open", "policies": {"user": "default"}}`). A missing default file is fine;
    a missing explicit path is an error."""
    env = os.environ if env is None else env
    explicit = Path(path).expanduser() if path else None
    if explicit is None and env.get("QUIS_CONFIG"):
        explicit = Path(env["QUIS_CONFIG"])  # as written, like Rust and TS: no `~` expansion
    file_path = explicit or default_config_path(env)
    if file_path is None:
        global _no_home_said
        if not _no_home_said:
            _no_home_said = True
            log.warning(_NO_HOME)
    cfg = AamConfig()
    problems: list[str] = []
    # No problem names the file's path: a config.invalid reply can reach every API caller (LiteLLM), and the path
    # can carry the user's name.
    text = None if file_path is None else _read_config_file(file_path)
    if text is not None:
        parsed = True
        try:
            data = yaml.load(text, Loader=_Yaml12Loader)  # a SafeLoader subclass
        except yaml.YAMLError:
            parsed = False
        if not parsed:
            # Raised outside the handler, so the parser error is neither chained nor kept as __context__: its
            # message and marks quote file content, and the file may hold custom terms (§6: one problem, no
            # parser message).
            raise ConfigError("the config file is not valid YAML")
        if data is not None:
            if not isinstance(data, Mapping):
                raise ConfigError("the config file: expected a mapping at the top level")
            cfg = _from_mapping(data, cfg, problems, file=True)
    elif explicit:
        raise ConfigError("the named config file does not exist (the path or QUIS_CONFIG)")

    # An empty variable is unset, as in Rust and TS (compose's `${VAR}` with VAR unset): the file or default stays.
    env_layer = _env_layer(env, problems)
    if env_layer:
        cfg = _from_mapping(env_layer, cfg, problems)
    if overrides:
        cfg = _from_mapping(overrides, cfg, problems)
    if cfg.remote.url is not None:
        # Hybrid mode sends the local output on: a policy that only reports sensitive data would let it leave the
        # machine.
        for setting, policy in (("policies.user", cfg.policy_user), ("policies.document", cfg.policy_document)):
            if policy not in HYBRID_POLICIES:
                problems.append(f"remote.url is set, but {setting} is a policy that masks nothing, so private "
                                "values would leave this computer: use aam.user or aam.document")
    if problems:
        # Never fall back to defaults: that would silently drop the user's custom terms (§6).
        raise ConfigError(*dict.fromkeys(problems))
    if cfg.named_term_sets:
        cfg = dataclasses.replace(cfg, warnings=term_set_warnings(cfg.named_term_sets))
        for warning in cfg.warnings:
            log.warning(warning)
    if cfg.remote.url is not None:
        # The key, from the environment this loader was given; hybrid mode refuses to start without one.
        key = env.get(cfg.remote.api_key_env, "").strip()
        cfg = dataclasses.replace(cfg, remote=dataclasses.replace(cfg.remote, api_key=Secret(key) if key else None))
    return cfg
