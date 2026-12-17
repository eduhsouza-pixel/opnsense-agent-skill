#!/usr/bin/env python3
"""Rebuild endpoints.json from the OPNsense source tree. Standard library only.

    git clone --depth 1 -b stable/26.7 https://github.com/opnsense/core.git
    git clone --depth 1 -b stable/26.7 https://github.com/opnsense/plugins.git
    python tools/build_index.py --core core --plugins plugins --release 26.7

Reading the PHP instead of the published reference settles the two things that
reference gets wrong: actions inherited from a base class are included, and the
HTTP method comes from the isPost()/isGet() guards the code actually runs,
followed through $this->helper() and parent:: calls.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                   "skills", "opnsense", "scripts", "data", "endpoints.json")

CLASS_RE = re.compile(r"^\s*((?:abstract\s+|final\s+)*)class\s+(\w+)(?:\s+extends\s+([\\\w]+))?", re.M)
FUNC_RE = re.compile(
    r"^    (?:(?:public|protected|private|static|final|abstract)\s+)*function\s+&?(\w+)\s*\(", re.M)
CALL_RE = re.compile(r"(?:\$this->|parent::|self::|static::)(\w+)\s*\(")
# Only comments that open a line: "/*" also occurs inside strings such as
# glob('/conf/backup/*'), and stripping from there would swallow whole methods.
COMMENT_RE = re.compile(r"^[ \t]*/\*.*?\*/|^[ \t]*//[^\n]*", re.S | re.M)


def snake(name: str) -> str:
    """DNat -> d_nat, addRule -> add_rule, getAliasUUID -> get_alias_u_u_i_d."""
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def split_args(text: str):
    """Split a PHP parameter list on top-level commas."""
    out, depth, cur = [], 0, ""
    for ch in text:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    return [a.strip() for a in out + [cur] if a.strip()]


def parse_params(text: str) -> str:
    params = []
    for arg in split_args(text):
        m = re.search(r"(\$\w+)\s*(?:=\s*(.+))?$", arg, re.S)
        if m:
            params.append(m.group(1) + ("=" + m.group(2).strip() if m.group(2) else ""))
    return ",".join(params)


def parse_file(path: str):
    with open(path, encoding="utf-8", errors="replace") as fh:
        src = COMMENT_RE.sub("", fh.read())
    m = CLASS_RE.search(src)
    if not m:
        return None
    funcs = {}
    hits = list(FUNC_RE.finditer(src))
    for i, f in enumerate(hits):
        depth, pos = 1, f.end()
        while pos < len(src) and depth:
            depth += {"(": 1, ")": -1}.get(src[pos], 0)
            pos += 1
        # PSR-12 keeps the closing brace of a method at its own indentation.
        stop = hits[i + 1].start() if i + 1 < len(hits) else len(src)
        funcs[f.group(1)] = (parse_params(src[f.end():pos - 1]), src[pos:stop],
                             "private" not in f.group(0) and "protected" not in f.group(0))
    ns = re.search(r"^namespace\s+([\\\w]+);", src, re.M)
    uses = {u.split("\\")[-1]: u for u in re.findall(r"^use\s+([\\\w]+);", src, re.M)}
    namespace = ns.group(1) if ns else ""
    parent = m.group(3)
    if parent:
        parent = parent.lstrip("\\") if "\\" in parent else uses.get(parent, f"{namespace}\\{parent}")
    return {"name": f"{namespace}\\{m.group(2)}", "abstract": "abstract" in m.group(1),
            "parent": parent, "funcs": funcs, "path": path.replace("\\", "/")}


def collect(root: str, kind: str, classes: dict) -> None:
    for base, _, files in os.walk(root):
        if "/controllers" not in base.replace("\\", "/"):
            continue
        for name in sorted(files):
            if name.endswith(".php"):
                cls = parse_file(os.path.join(base, name))
                if cls:
                    cls["kind"] = kind
                    classes[cls["name"]] = cls


def lineage(cls: dict, classes: dict):
    while cls:
        yield cls
        cls = classes.get(cls["parent"]) if cls["parent"] else None


def find_method(chain, name):
    for depth, cls in enumerate(chain):
        if name in cls["funcs"]:
            return depth, cls["funcs"][name]
    return None, None


def guards(chain, name, seen=None):
    """(checks_post, checks_get) for a method and every helper it calls."""
    seen = set() if seen is None else seen
    start, method = find_method(chain, name)
    if method is None or (start, name) in seen:
        return False, False
    seen.add((start, name))
    body = method[1]
    post, get = "isPost()" in body, "isGet()" in body
    for call in CALL_RE.finditer(body):
        sub = chain[start + 1:] if call.group(0).startswith("parent::") else chain
        p, g = guards(sub, call.group(1), seen)
        post, get = post or p, get or g
    return post, get


def verb(chain, name) -> str:
    post, get = guards(chain, name)
    command = name[:-len("Action")].lower()
    if command.startswith("search"):
        return "GET,POST"
    if command == "status" and post:
        return "GET,POST"  # firmware/status and captiveportal/access/status answer both
    if post:
        return "POST"
    if get or re.match(r"(get|list|status|show|info|is|export|download)", command):
        return "GET"
    return "GET,POST"


# LogController answers any command through __call: the command names the log's
# module and the first argument its scope, as in diagnostics/log/core/system.
DYNAMIC = [{"m": "GET,POST", "k": "core", "mod": "diagnostics", "ctl": "log", "cmd": "core",
            "camel": "", "p": "$scope,$action=''", "dynamic": True}]


def build(classes: dict):
    rows = {(r["mod"], r["ctl"], r["cmd"]): r for r in DYNAMIC}
    for cls in classes.values():
        m = re.search(r"/controllers/[^/]+/([^/]+)/Api/(\w+)Controller\.php$", cls["path"])
        if not m or cls["abstract"]:
            continue
        chain = list(lineage(cls, classes))
        mod, ctl = m.group(1).lower(), snake(m.group(2))
        names = {n for c in chain for n, f in c["funcs"].items() if n.endswith("Action") and f[2]}
        for name in names:
            depth, (params, _, _) = find_method(chain, name)
            action = name[:-len("Action")]
            cmd = snake(action)
            row = {"m": verb(chain, name), "k": cls["kind"], "mod": mod, "ctl": ctl,
                   "cmd": cmd, "camel": action if action != cmd else "", "p": params}
            if depth:
                row["inherited"] = True
            # Core is collected first and wins over a plugin with the same route.
            rows.setdefault((mod, ctl, cmd), row)
    return [rows[k] for k in sorted(rows)]


def revision(path: str) -> str:
    try:
        return subprocess.check_output(["git", "-C", path, "rev-parse", "--short", "HEAD"],
                                       text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--core", required=True)
    ap.add_argument("--plugins")
    ap.add_argument("--release", required=True, help="label stored in the index, e.g. 26.7")
    ap.add_argument("--out", default=OUT)
    ns = ap.parse_args()

    classes: dict = {}
    collect(ns.core, "core", classes)
    source = f"opnsense/core@{revision(ns.core)}"
    if ns.plugins:
        extra: dict = {}
        collect(ns.plugins, "plugins", extra)
        classes = {**extra, **classes}
        classes = dict(sorted(classes.items(), key=lambda kv: kv[1]["kind"]))
        source += f" opnsense/plugins@{revision(ns.plugins)}"
    rows = build(classes)
    if not rows:
        print("no API controllers found — is --core a checkout of opnsense/core?", file=sys.stderr)
        return 1
    head = {"release": ns.release, "source": source,
            "note": "Generated by tools/build_index.py from the PHP controllers. The controller "
                    "segment is literal (d_nat, not dnat); commands accept snake_case or camelCase.",
            "count": len(rows)}
    with open(ns.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(head, ensure_ascii=False)[:-1] + ', "endpoints": [\n')
        fh.write(",\n".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False) for r in rows))
        fh.write("\n]}\n")
    mods = len({r["mod"] for r in rows})
    ctls = len({(r["mod"], r["ctl"]) for r in rows})
    print(f"{len(rows)} endpoints, {mods} modules, {ctls} controllers -> {os.path.normpath(ns.out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
