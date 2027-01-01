"""Modes, rulesets, categories and the pending queue — SPEC sections 8 and 9.

Everything here is plain objects shared by the addon and the API server; they
run in one process on one asyncio loop, so there is no locking and no IPC.
"""

from __future__ import annotations

import asyncio
import fnmatch
import functools
import hashlib
import ipaddress
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass, field

import yaml

MODES = ("lockdown", "default-deny", "default-allow", "log-only")

DEFAULT_SETTINGS = {"mode": "default-deny", "pending_timeout": 30}


@functools.lru_cache(maxsize=None)
def _network(pattern: str):
    """The pattern read as an IP network, or None if it is not one."""
    try:
        return ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return None


def match_host(pattern: str, host: str) -> bool:
    """A glob against the hostname, a CIDR, or a regex written as /.../."""
    if len(pattern) > 2 and pattern.startswith("/") and pattern.endswith("/"):
        return re.search(pattern[1:-1], host, re.IGNORECASE) is not None
    if "/" in pattern:
        net = _network(pattern)
        if net is not None:
            try:
                # A literal IPv6 host arrives bracketed from a Host header.
                return ipaddress.ip_address(host.strip("[]")) in net
            except ValueError:
                return False  # a name is not an address, so no CIDR covers it
    return fnmatch.fnmatchcase(host.lower(), pattern.lower())


def reverse_ip(name: str):
    """The address a full in-addr.arpa or ip6.arpa name stands for, or None."""
    name = name.lower().rstrip(".")
    try:
        if name.endswith(".in-addr.arpa"):
            parts = name.removesuffix(".in-addr.arpa").split(".")
            return ipaddress.IPv4Address(".".join(reversed(parts))) if len(parts) == 4 else None
        nibbles = name.removesuffix(".ip6.arpa").split(".")
        if len(nibbles) != 32:
            return None
        h = "".join(reversed(nibbles))
        return ipaddress.IPv6Address(":".join(h[i:i + 4] for i in range(0, 32, 4)))
    except ValueError:
        return None


def match_path(pattern: str, path: str | None) -> bool:
    """Space-separated globs, first match wins — one rule, several paths."""
    # A rule carrying a path cannot match a request whose path is unknown —
    # a tunnelled connection, or a CONNECT. SPEC section 8.2.
    if path is None:
        return False
    return any(fnmatch.fnmatchcase(path, p) for p in pattern.split())


@dataclass
class Rule:
    match: str
    action: str
    path: str | None = None
    note: str = ""
    enabled: bool = True

    def matches(self, host: str, path: str | None) -> bool:
        if not match_host(self.match, host):
            return False
        return self.path is None or match_path(self.path, path)


def _identity(rule: dict) -> tuple:
    """What makes two rules of a ruleset the same one: not the note, and not
    whether they are switched on."""
    match = str(rule.get("match") or "").strip()
    if not (len(match) > 2 and match.startswith("/") and match.endswith("/")):
        match = match.lower()  # globs ignore case; in a regex \\s is not \\S
    return match, rule.get("action", "deny"), rule.get("path") or None


def _refuse_duplicate(rule: dict, others: list[dict], filename: str) -> None:
    if _identity(rule) in [_identity(other) for other in others]:
        raise ValueError(f"{filename} already has that rule")


@dataclass
class Ruleset:
    name: str
    filename: str
    description: str = ""
    enabled: bool = True
    rules: list[Rule] = field(default_factory=list)


class Policy:
    """Rulesets, categories and settings, reloaded when their mtime changes."""

    def __init__(self, state_dir: str, emit=None):
        self.state = state_dir
        self.rulesets_dir = os.path.join(state_dir, "rulesets")
        self.categories_path = os.path.join(state_dir, "categories.yml")
        self.settings_path = os.path.join(state_dir, "settings.json")

        self.rulesets: dict[str, Ruleset] = {}
        self.categories: list[tuple[str, str]] = []
        self.settings: dict = dict(DEFAULT_SETTINGS)

        self._mtimes: dict[str, float] = {}
        self.pending = PendingQueue(self, emit)

        self.reload(force=True)

    # -- loading ---------------------------------------------------------

    def _stamp(self) -> dict[str, float]:
        stamp = {}
        for path in (self.categories_path, self.settings_path):
            stamp[path] = os.path.getmtime(path) if os.path.exists(path) else 0.0
        if os.path.isdir(self.rulesets_dir):
            for name in os.listdir(self.rulesets_dir):
                if name.endswith((".yml", ".yaml")):
                    full = os.path.join(self.rulesets_dir, name)
                    stamp[full] = os.path.getmtime(full)
        return stamp

    def reload(self, force: bool = False) -> bool:
        """Re-read anything whose mtime moved. Returns True if something did."""
        stamp = self._stamp()
        if not force and stamp == self._mtimes:
            return False
        self._mtimes = stamp

        rulesets: dict[str, Ruleset] = {}
        for path in sorted(p for p in stamp if p.startswith(self.rulesets_dir + os.sep)):
            try:
                doc = yaml.safe_load(open(path)) or {}
            except Exception as exc:  # a half-saved edit must not empty the policy
                print_stderr(f"ruleset {path}: {exc}")
                old = self.rulesets.get(os.path.basename(path))
                if old:
                    rulesets[old.filename] = old
                continue
            filename = os.path.basename(path)
            rulesets[filename] = Ruleset(
                name=doc.get("name") or os.path.splitext(filename)[0],
                filename=filename,
                description=doc.get("description", ""),
                enabled=bool(doc.get("enabled", True)),
                rules=[
                    Rule(
                        match=str(r["match"]),
                        action=r.get("action", "deny"),
                        path=r.get("path"),
                        note=r.get("note", ""),
                        enabled=bool(r.get("enabled", True)),
                    )
                    for r in doc.get("rules") or []
                    if r.get("match")
                ],
            )
        self.rulesets = rulesets

        cats = []
        if os.path.exists(self.categories_path):
            doc = yaml.safe_load(open(self.categories_path)) or {}
            for entry in doc.get("categories") or []:
                if entry.get("pattern"):
                    cats.append((str(entry["pattern"]), entry.get("category", "unknown")))
        self.categories = cats

        settings = dict(DEFAULT_SETTINGS)
        if os.path.exists(self.settings_path):
            try:
                settings.update(json.load(open(self.settings_path)))
            except Exception as exc:
                print_stderr(f"settings.json: {exc}")
        if settings.get("mode") not in MODES:
            settings["mode"] = DEFAULT_SETTINGS["mode"]
        self.settings = settings
        return True

    # -- settings --------------------------------------------------------

    @property
    def mode(self) -> str:
        return self.settings["mode"]

    @property
    def timeout(self) -> float:
        return float(self.settings.get("pending_timeout") or 30)

    def set_mode(self, mode: str) -> None:
        if mode not in MODES:
            raise ValueError(f"unknown mode: {mode}")
        self.settings["mode"] = mode
        self._write_settings()

    def _write_settings(self) -> None:
        _atomic_write(self.settings_path, json.dumps(self.settings, indent=2))
        self._mtimes = self._stamp()

    def set_enabled(self, filename: str, enabled: bool) -> None:
        # A line edit rather than a YAML round trip. These files are meant to
        # be hand-edited and kept in git, and safe_dump would silently drop
        # every comment in one the moment somebody flicked a toggle.
        ruleset = self.rulesets[filename]
        self._set_key(filename, "enabled", "true" if enabled else "false",
                      lambda doc: bool(doc.get("enabled", True)) is bool(enabled))
        ruleset.enabled = enabled
        self._mtimes = self._stamp()

    def set_name(self, filename: str, name: str) -> None:
        """Rename the ruleset, not the file.

        The filename is what a saved rule, an error message and the UI's
        picker all refer to, so it stays put; `name` is only what the operator
        calls it.
        """
        ruleset = self.rulesets[filename]
        name = (name or "").strip()
        if not name:
            raise ValueError("a ruleset needs a name")
        self._set_key(filename, "name", _scalar(name),
                      lambda doc: (doc.get("name") or "") == name)
        ruleset.name = name
        self._mtimes = self._stamp()

    def set_description(self, filename: str, description: str) -> None:
        ruleset = self.rulesets[filename]
        description = (description or "").strip()
        self._set_key(filename, "description", _scalar(description),
                      lambda doc: (doc.get("description") or "") == description)
        ruleset.description = description
        self._mtimes = self._stamp()

    def _set_key(self, filename: str, key: str, raw: str, ok) -> None:
        """Replace one top-level scalar, or add it, without touching the rest."""
        path = os.path.join(self.rulesets_dir, filename)
        text = open(path).read()
        edited, count = re.subn(
            rf"^{key}:.*$", f"{key}: {raw}", text, count=1, flags=re.MULTILINE
        )
        if count == 0:
            edited = f"{key}: {raw}\n{text}"

        if not _write_checked(path, edited, ok):
            doc = yaml.safe_load(text) or {}
            doc[key] = yaml.safe_load(raw)
            _write_yaml(path, doc)

    def set_rules_enabled(self, filename: str, indexes: list[int], enabled: bool) -> None:
        """Flip `enabled` on some rules of one ruleset, comments intact.

        One call for a whole drag: the UI paints across a run of rules and
        commits once, so the file is written once and reloaded once.
        """
        value = "true" if enabled else "false"
        self._edit_rules(
            filename, indexes,
            lambda lines, span: _set_item_key(lines, *span, "enabled", value),
            lambda doc: all(bool(doc["rules"][i].get("enabled", True)) is bool(enabled)
                            for i in indexes),
            lambda doc: [doc["rules"][i].update(enabled=enabled) for i in indexes],
        )

    def _edit_rules(self, filename: str, indexes, edit, ok, rewrite) -> None:
        """Apply a line edit to some rules, checking the result before keeping it.

        Line arithmetic rather than a YAML round trip, because these files
        carry the user's comments; `rewrite` is the round trip, used only when
        a file's shape defeats the line edit.
        """
        path = os.path.join(self.rulesets_dir, filename)
        text = open(path).read()
        lines = text.split("\n")
        spans = _rule_spans(lines)

        indexes = sorted({int(i) for i in indexes})
        if not indexes or indexes[0] < 0 or indexes[-1] >= len(spans):
            raise IndexError(f"{filename} has {len(spans)} rules")

        # From the bottom, so an insertion never moves a span still to come.
        for index in reversed(indexes):
            edit(lines, spans[index])

        if not _write_checked(path, "\n".join(lines), ok):
            doc = yaml.safe_load(text) or {}
            rewrite(doc)
            _write_yaml(path, doc)
        self.reload(force=True)

    def create_ruleset(self, name: str) -> str:
        """A new, empty, enabled ruleset. Returns the filename it was given.

        The filename comes from a slug of the name and never from the input
        directly: this is the one place the operator's text would otherwise
        reach a path.
        """
        name = (name or "").strip()
        slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
        if not slug:
            raise ValueError("a ruleset needs a name with a letter or digit in it")

        filename = f"{slug}.yml"
        path = os.path.join(self.rulesets_dir, filename)
        if os.path.exists(path):
            raise ValueError(f"{filename} already exists")

        # `rules:` bare rather than `rules: []`, so that the first saved rule
        # can be appended as a line instead of forcing a rewrite.
        header = yaml.safe_dump(
            {"name": name, "description": "created from the UI", "enabled": True},
            sort_keys=False, default_flow_style=False,
        )
        with open(path, "w") as fh:
            fh.write(header + "rules:\n")
        self.reload(force=True)
        return filename

    def set_rule_field(self, filename: str, index: int, key: str, value: str) -> None:
        """Change one field of one rule, in place, comments and neighbours untouched."""
        if key not in ("action", "match", "path", "note"):
            raise ValueError(f"a rule has no {key}")
        value = (value or "").strip()
        if key == "action" and value not in ("allow", "deny", "tunnel"):
            raise ValueError(f"unknown action: {value}")
        if key == "match" and not value:
            raise ValueError("a rule needs a host to match")

        # The path is the one field a rule can do without, and an absent one is
        # written as null rather than as an empty string it would then match on.
        blank = None if key == "path" else ""
        want = value or blank
        if key != "note":
            with open(os.path.join(self.rulesets_dir, filename)) as fh:
                rules = (yaml.safe_load(fh) or {}).get("rules") or []
            if 0 <= index < len(rules):
                _refuse_duplicate(
                    {**rules[index], key: want},
                    rules[:index] + rules[index + 1:], filename,
                )
        raw = "null" if want is None else value if key == "action" else _scalar(value)
        self._edit_rules(
            filename, [index],
            lambda lines, span: _set_item_key(lines, *span, key, raw),
            lambda doc: (doc["rules"][index].get(key) or blank) == want,
            lambda doc: doc["rules"][index].update({key: want}),
        )

    def delete_rule(self, filename: str, index: int) -> None:
        """Remove one rule and the lines it owns, the other rules untouched.

        A comment sitting between two rules belongs to the span of the one
        above it, so deleting a rule takes the comments written under it with
        it — which is where a note about that rule is.
        """
        path = os.path.join(self.rulesets_dir, filename)
        before = (yaml.safe_load(open(path).read()) or {}).get("rules") or []
        want = [r for i, r in enumerate(before) if i != index]

        def cut(lines, span):
            del lines[span[0]:span[1] + 1]

        self._edit_rules(
            filename, [index],
            cut,
            lambda doc: (doc.get("rules") or []) == want,
            lambda doc: doc["rules"].pop(index),
        )

    def move_rule(self, src: str, index: int, dst: str, at: int | None = None) -> None:
        """Move one rule within its ruleset, or into another one, at `at`.

        The rule's lines travel with it, comments and all, for the reason
        delete_rule takes them along: what is written under a rule is about
        that rule. `at` is the index it lands on in `dst` once it has left
        `src`; None puts it at the end.
        """
        for name in (src, dst):
            if name not in self.rulesets:
                raise KeyError(name)

        src_path = os.path.join(self.rulesets_dir, src)
        dst_path = os.path.join(self.rulesets_dir, dst)
        src_doc = yaml.safe_load(open(src_path).read()) or {}
        dst_doc = yaml.safe_load(open(dst_path).read()) or {}

        src_lines = open(src_path).read().split("\n")
        spans = _rule_spans(src_lines)
        if not 0 <= index < len(spans):
            raise IndexError(f"{src} has {len(spans)} rules")
        block = src_lines[spans[index][0]:spans[index][1] + 1]
        del src_lines[spans[index][0]:spans[index][1] + 1]

        moved = (src_doc.get("rules") or [])[index]
        want_src = [r for i, r in enumerate(src_doc.get("rules") or []) if i != index]
        want_dst = list(want_src) if src == dst else list(dst_doc.get("rules") or [])

        # Within one file the rule is placed in the lines it has already left,
        # so the two edits are one edit and there is one file to write.
        dst_lines = src_lines if src == dst else open(dst_path).read().split("\n")
        dst_spans = _rule_spans(dst_lines)
        at = len(dst_spans) if at is None else max(0, min(int(at), len(dst_spans)))
        if src != dst:
            _refuse_duplicate(moved, want_dst, dst)
        want_dst.insert(at, moved)

        if at < len(dst_spans):
            cut = dst_spans[at][0]
        elif dst_spans:
            cut = dst_spans[-1][1] + 1
        else:
            # An empty ruleset: the first rule goes under the `rules:` key.
            key = next((n for n, line in enumerate(dst_lines)
                        if re.match(r"^rules:", line)), None)
            cut = len(dst_lines) if key is None else key + 1
        dst_lines[cut:cut] = block

        def rules_of(text):
            try:
                return (yaml.safe_load(text) or {}).get("rules") or []
            except Exception:
                return None

        src_text, dst_text = "\n".join(src_lines), "\n".join(dst_lines)
        # Both files are checked before either is written: a move that landed
        # in one and not the other would drop the rule or keep two of it.
        if src == dst:
            kept = rules_of(dst_text) == want_dst
            if kept:
                _atomic_write(dst_path, dst_text)
        else:
            kept = rules_of(src_text) == want_src and rules_of(dst_text) == want_dst
            if kept:
                _atomic_write(src_path, src_text)
                _atomic_write(dst_path, dst_text)

        if not kept:
            # A file whose shape defeats the line edit is round-tripped, as
            # everywhere else here — the rules survive, the comments do not.
            if src != dst:
                src_doc["rules"] = want_src
                _write_yaml(src_path, src_doc)
            dst_doc["rules"] = want_dst
            _write_yaml(dst_path, dst_doc)
        self.reload(force=True)

    def append_rule(self, filename: str, rule: Rule) -> None:
        self.append_rules(filename, [rule])

    def append_rules(self, filename: str, rules: list[Rule]) -> None:
        """Add rules to the end of a ruleset, in one write.

        A whole row of drafts from the UI arrives together, so the file is
        written once rather than once per rule. A rule the ruleset already has
        is not added again, only switched on if it was off: a burst of pending
        requests to one host is answered one click at a time, and each click
        saves the same rule.
        """
        path = os.path.join(self.rulesets_dir, filename)
        if not os.path.exists(path):
            # Rulesets are made by create_ruleset, which names and describes
            # them. Conjuring one here would leave a file with no name in it.
            raise KeyError(filename)
        if not rules:
            return

        entries = []
        for rule in rules:
            if not (rule.match or "").strip():
                raise ValueError("a rule needs a host to match")
            if rule.action not in ("allow", "deny", "tunnel"):
                raise ValueError(f"unknown action: {rule.action}")
            entry = {"match": rule.match.strip(), "action": rule.action}
            if rule.path:
                entry["path"] = rule.path
            if rule.note:
                entry["note"] = rule.note
            entries.append(entry)

        doc = yaml.safe_load(open(path).read()) or {}
        known = [_identity(r) for r in doc.get("rules") or []]
        fresh, off = [], []
        for entry in entries:
            key = _identity(entry)
            if key not in known:
                known.append(key)
                fresh.append(entry)
                continue
            # Every copy off, in a file that already holds duplicates or not.
            same = [i for i, r in enumerate(doc.get("rules") or [])
                    if _identity(r) == key]
            if same and not any(doc["rules"][i].get("enabled", True) for i in same):
                off.append(same[0])
        if off:
            self.set_rules_enabled(filename, off, True)
        entries = fresh
        if not entries:
            return

        text = open(path).read()
        doc = yaml.safe_load(text) or {}
        before = len(doc.get("rules") or [])

        # Appended as lines, for the same reason set_enabled edits one: the
        # comments in these files are the user's. It only lands correctly when
        # `rules:` is the last key, so the result is parsed before it is kept
        # and a file shaped otherwise falls back to the rewrite.
        indent = re.findall(r"^(\s*)- ", text, re.MULTILINE)
        lead = indent[-1] if indent else "  "
        candidate = text + ("" if text.endswith("\n") else "\n")
        for entry in entries:
            # width=inf: a flow mapping that wrapped would still parse, but it
            # would no longer be one line, and the line edits that toggle and
            # retitle a rule work a line at a time.
            flow = yaml.safe_dump(entry, default_flow_style=True, sort_keys=False,
                                  width=10 ** 9).strip()
            candidate += f"{lead}- {flow}\n"

        if not _write_checked(
            path, candidate,
            lambda new: len(new.get("rules") or []) == before + len(entries),
        ):
            doc.setdefault("rules", []).extend(entries)
            _write_yaml(path, doc)
        self.reload(force=True)

    # -- decisions -------------------------------------------------------

    def category(self, host: str) -> str:
        for pattern, cat in self.categories:
            if match_host(pattern, host):
                return cat
        return "unknown"

    def decide_tcp(self, host: str, port: int) -> tuple[str, str, Rule | None]:
        """decide_rule() for a raw TCP stream (ssh through CONNECT, say).

        Only `tunnel` opens one, or a mode that allows everything: an `allow`
        rule written for a host's HTTPS must not also open its port 22, and
        there is no request a human could be shown and held on. Rules are
        tried against `host:port` as well as `host`, so `github.com:22` opens
        ssh alone, while a bare `github.com` tunnel would also stop HTTPS to
        it being inspected. A deny on either form wins. SPEC 8.2.
        """
        decisions = [self.decide_rule(f"{host}:{port}", None),
                     self.decide_rule(host, None)]
        for wanted in ("deny", "tunnel"):
            for action, label, rule in decisions:
                if action == wanted:
                    return action, label, rule
        if self.mode in ("default-allow", "log-only"):
            return "tunnel", f"mode:{self.mode}", None
        return "deny", "tcp:no tunnel rule", None

    def decide_tls(self, host: str, port: int) -> tuple[str, str, Rule | None]:
        """decide_rule() at the TLS handshake, where `tunnel` skips interception.

        `host:port` is tried as well as `host`, so a tunnel written as
        `site.example:443` (the form the UI's tunnel row suggests) passes TLS
        through as a bare `site.example` one would. A deny or tunnel on the
        bare host still decides first. SPEC 8.2.
        """
        action, label, rule = self.decide_rule(host, None)
        if action in ("deny", "tunnel"):
            return action, label, rule
        by_port = self.decide_rule(f"{host}:{port}", None)
        return by_port if by_port[0] == "tunnel" else (action, label, rule)

    def decide_dns(self, name: str) -> tuple[str, str, Rule | None]:
        """A query to the proxy's DNS listener: allow unless something denies.

        Nothing is held — a resolver gives up after a few seconds — and a name
        nothing mentions is answered, since looking names up is the point.
        Reverse lookups are answered only for public addresses: the proxy
        resolves through docker, which would name every agent container.
        """
        name = name.rstrip(".")
        if self.mode == "lockdown":
            return "deny", "mode:lockdown", None
        if name.lower().endswith((".in-addr.arpa", ".ip6.arpa")):
            ip = reverse_ip(name)
            if ip is None or not ip.is_global:
                return "deny", "dns:private address", None
        action, label, rule = self.decide_rule(name, None)
        if action == "deny":
            return action, label, rule
        return "allow", label if rule else "dns:answered by default", rule

    def decide(self, host: str, path: str | None) -> tuple[str, str]:
        """(action, rule label). action is allow, deny, tunnel or pending."""
        return self.decide_rule(host, path)[:2]

    def decide_rule(self, host: str, path: str | None) -> tuple[str, str, Rule | None]:
        """decide(), plus the rule that decided — None when the mode did.

        The label carries the note, which rules saved from the UI all share,
        so the log keeps the rule's match and path too: what lets the UI find
        the rule again, whatever has been added or moved around it since.
        """
        self.reload()
        mode = self.mode

        if mode == "lockdown":
            return "deny", "mode:lockdown", None

        # Deny first, then tunnel, then allow: a deny in any enabled ruleset
        # cannot be overridden by an allow somewhere else. SPEC section 8.2.
        for action in ("deny", "tunnel", "allow"):
            for filename in sorted(self.rulesets):
                ruleset = self.rulesets[filename]
                if not ruleset.enabled:
                    continue
                for rule in ruleset.rules:
                    if not rule.enabled:
                        continue
                    if rule.action == action and rule.matches(host, path):
                        return action, f"{filename}:{rule.note or rule.match}", rule

        if mode in ("default-allow", "log-only"):
            return "allow", f"mode:{mode}", None
        return "pending", f"mode:{mode}", None

    def disabled_allow(self, host: str, path: str | None) -> dict | None:
        """The first allow rule that would have matched, were it switched on.

        A pending ask usually means nothing covers the request — but sometimes
        it means the rule that covers it, or its whole ruleset, is switched
        off. The UI offers to switch it back on rather than have somebody save
        a second copy of a rule they already wrote.
        """
        for filename in sorted(self.rulesets):
            ruleset = self.rulesets[filename]
            for index, rule in enumerate(ruleset.rules):
                if rule.action != "allow" or not rule.matches(host, path):
                    continue
                if ruleset.enabled and rule.enabled:
                    continue  # it matched and is on, so this was never pending
                return {
                    "file": filename,
                    "ruleset": ruleset.name,
                    "index": index,
                    "rule": rule.note or rule.match,
                    "ruleset_off": not ruleset.enabled,
                    "rule_off": not rule.enabled,
                }
        return None

    def snapshot(self) -> dict:
        """What GET /api/policy serves, on both ports."""
        effective = {"allow": [], "deny": [], "tunnel": []}
        for filename in sorted(self.rulesets):
            ruleset = self.rulesets[filename]
            if not ruleset.enabled:
                continue
            for rule in ruleset.rules:
                if rule.enabled and rule.action in effective:
                    effective[rule.action].append(
                        {"match": rule.match, "path": rule.path, "note": rule.note,
                         "ruleset": filename}
                    )
        return {
            "mode": self.mode,
            "pending_timeout": self.timeout,
            "rulesets": [
                {"name": r.name, "file": r.filename, "description": r.description,
                 "enabled": r.enabled,
                 "allows": sum(1 for rule in r.rules if rule.action == "allow"),
                 "denies": sum(1 for rule in r.rules if rule.action != "allow")}
                for r in (self.rulesets[f] for f in sorted(self.rulesets))
            ],
            "effective": effective,
        }


# -- the pending queue — SPEC section 8.3 --------------------------------


def ask_key(method: str | None, host: str, path: str | None) -> str:
    raw = f"{method}\0{host}\0{path}".encode()
    return hashlib.sha1(raw).hexdigest()[:16]


@dataclass
class PendingEntry:
    key: str
    method: str | None
    host: str
    path: str | None
    url: str
    cat: str
    created: float
    disabled_allow: dict | None = None
    clients: set = field(default_factory=set)
    waiters: set = field(default_factory=set)

    def as_json(self) -> dict:
        return {
            "key": self.key,
            "method": self.method,
            "host": self.host,
            "path": self.path,
            "url": self.url,
            "cat": self.cat,
            "disabled_allow": self.disabled_allow,
            "clients": sorted(self.clients),
            "waiters": len(self.waiters),
            "waiting_ms": int((time.time() - self.created) * 1000),
        }


class PendingQueue:
    """One entry per ask key; every request on that key shares one decision."""

    def __init__(self, policy: Policy, emit=None):
        self.policy = policy
        self.entries: dict[str, PendingEntry] = {}
        self._emit = emit or (lambda event, data: None)

    async def ask(self, method, host, path, url, cat, client) -> tuple[str, str]:
        key = ask_key(method, host, path)
        entry = self.entries.get(key)
        if entry is None:
            entry = PendingEntry(key, method, host, path, url, cat, time.time(),
                                 self.policy.disabled_allow(host, path))
            self.entries[key] = entry
        entry.clients.add(client)

        waiter = asyncio.get_running_loop().create_future()
        entry.waiters.add(waiter)
        self._emit("pending", entry.as_json())

        # Per waiter, not per entry: a flow that attached late gets its own
        # full timeout, and a long-lived entry does not kill a fresh request.
        try:
            decision = await asyncio.wait_for(waiter, self.policy.timeout)
            rule = f"pending:{decision}"
        except (asyncio.TimeoutError, TimeoutError):
            decision, rule = "deny", "pending:timeout"
        finally:
            entry.waiters.discard(waiter)
            if not entry.waiters:
                self.entries.pop(key, None)
                self._emit("resolved", {"key": key})

        return decision, rule

    def resolve(self, key: str, decision: str, save_to=None, scope="host",
                enable: bool = False) -> int:
        entry = self.entries.get(key)
        if entry is None:
            raise KeyError(key)

        # Switching the existing rule back on, instead of saving a duplicate:
        # both halves, because a rule that is off inside a ruleset that is off
        # would otherwise come straight back as the next ask.
        spot = entry.disabled_allow
        if enable and spot:
            if spot["ruleset_off"]:
                self.policy.set_enabled(spot["file"], True)
            if spot["rule_off"]:
                self.policy.set_rules_enabled(spot["file"], [spot["index"]], True)

        if save_to:
            path = None
            if scope == "host+path" and entry.path:
                path = entry.path.rsplit("/", 1)[0] + "/*"
            self.policy.append_rule(
                save_to,
                Rule(match=entry.host, action=decision, path=path,
                     note="saved from the UI"),
            )

        released = self._release(entry, decision)
        if save_to or enable:
            # A burst to one host stacks an entry per path. Whatever a rule now
            # answers the same way is not asked about again.
            for other in list(self.entries.values()):
                action, _, rule = self.policy.decide_rule(other.host, other.path)
                if other is not entry and rule and action == decision:
                    released += self._release(other, decision)
        return released

    def _release(self, entry: PendingEntry, decision: str) -> int:
        waiters = [w for w in entry.waiters if not w.done()]
        for waiter in waiters:
            waiter.set_result(decision)
        return len(waiters)

    def as_json(self) -> list[dict]:
        return [e.as_json() for e in self.entries.values()]


def _scalar(text: str) -> str:
    return yaml.safe_dump(text or "", default_style='"').strip()


def _rule_spans(lines: list[str]) -> list[tuple[int, int]]:
    """The first and last line of each item under `rules:`.

    Line arithmetic rather than a YAML round trip, because these files carry
    the user's comments and safe_dump would drop every one of them.
    """
    spans: list[list[int]] = []
    inside = False
    for number, line in enumerate(lines):
        if re.match(r"^rules:", line):
            inside = True
            continue
        if not inside:
            continue
        if re.match(r"^\s*-\s", line):
            spans.append([number, number])
        elif line.strip() and not line[:1].isspace():
            break  # the next top-level key ends the list
        elif spans:
            spans[-1][1] = number
    return [(start, end) for start, end in spans]


def _set_item_key(lines: list[str], start: int, end: int, key: str, raw: str) -> None:
    """Set one key on one rule, in whichever style that rule is written in."""
    flow = re.match(r"^(\s*)-\s*\{(.*)\}\s*$", lines[start])
    if flow:
        indent, inner = flow.groups()
        # A quoted value can hold a comma, so the existing pair is removed by
        # splitting on the key rather than by a blind comma split.
        inner = re.sub(rf",?\s*{key}:\s*(\"(?:[^\"\\\\]|\\\\.)*\"|[^,}}]*)", "", inner)
        inner = inner.strip().strip(",").strip()
        lines[start] = f"{indent}- {{{inner}, {key}: {raw}}}"
        return

    for number in range(start, end + 1):
        if re.match(rf"^\s*(-\s+)?{key}:", lines[number]):
            lines[number] = re.sub(rf"{key}:.*", f"{key}: {raw}", lines[number])
            return

    content = [n for n in range(start, end + 1)
               if lines[n].strip() and not lines[n].lstrip().startswith("#")]
    indent = re.match(r"^(\s*)", lines[start]).group(1) + "  "
    lines.insert(content[-1] + 1, f"{indent}{key}: {raw}")


def _write_checked(path: str, text: str, ok) -> bool:
    """Write only if the result parses and says what it was meant to say."""
    try:
        doc = yaml.safe_load(text) or {}
    except Exception:
        return False
    if not ok(doc):
        return False
    _atomic_write(path, text)
    return True


def _write_yaml(path: str, doc: dict) -> None:
    _atomic_write(path, yaml.safe_dump(doc, sort_keys=False, default_flow_style=False))


def _atomic_write(path: str, text: str) -> None:
    """Replace a file's contents in one step, through a temporary of its own.

    A fixed `path + ".tmp"` would be shared by two writers, and two writes that
    overlapped would interleave into one file rather than one winning; the
    mode is set because these are read by an arbitrary host uid.
    """
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".write-")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def print_stderr(message: str) -> None:
    import sys

    print(f"dev-agent-proxy: {message}", file=sys.stderr, flush=True)
