#!/usr/bin/env python3
"""MCP server exposing the OPNsense API as tools. Standard library only.

Speaks JSON-RPC 2.0 over stdio, so any MCP client can use it without installing
an SDK. Wraps opnsense.py, which lives beside this file.

Credentials come from the environment (see .env.example). Set
OPNSENSE_MCP_READONLY=1 to refuse every mutating call, whatever its HTTP method —
the endpoint index, reads and searches keep working.

Run directly to self-test:  python mcp_server.py --selftest
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_tools  # noqa: E402
import opnsense as opn  # noqa: E402

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18"}
SERVER_INFO = {"name": "opnsense", "version": "1.2.0"}


def readonly() -> bool:
    return os.environ.get("OPNSENSE_MCP_READONLY", "").lower() in ("1", "true", "yes")


# --------------------------------------------------------------------------- tools

TOOLS = [
    {
        "name": "opnsense_find_endpoint",
        "description": (
            "Search the offline index of OPNsense API endpoints by keyword. "
            "ALWAYS use this before calling opnsense_get or opnsense_post — endpoint "
            "names are not guessable (port forwards live at firewall/d_nat, not "
            "firewall/dnat). Works without credentials."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Keywords, e.g. 'port forward' or 'dhcp lease'"},
                "module": {"type": "string", "description": "Restrict to one module, e.g. 'firewall'"},
                "limit": {"type": "integer", "default": 40},
            },
            "required": ["query"],
        },
    },
    {
        "name": "opnsense_describe_controller",
        "description": (
            "List every command on one controller (e.g. 'firewall/filter') plus the "
            "endpoint that commits changes for it. Works without credentials."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "controller": {"type": "string", "description": "module/controller, e.g. 'firewall/d_nat'"},
            },
            "required": ["controller"],
        },
    },
    {
        "name": "opnsense_get",
        "description": (
            "GET an OPNsense API endpoint. Path is module/controller/command, e.g. "
            "'firewall/filter/get_rule'. Extra URL segments go in args. To list or filter "
            "rows use opnsense_search: a GET on a search_* endpoint ignores the filter."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "args": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["path"],
        },
    },
    {
        "name": "opnsense_search",
        "description": (
            "Query a search_* grid endpoint and return a compact table. Read-only. Prefer "
            "this over opnsense_get for lists. For firewall/filter/search_rule, "
            "params {'show_all': '1'} adds per-rule hit counters, and "
            "{'interface': 'wan'} restricts the list to one interface."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "e.g. 'firewall/alias/search_item'"},
                "phrase": {"type": "string", "description": "Words every row must contain"},
                "fields": {"type": "array", "items": {"type": "string"}, "description": "Columns to return"},
                "limit": {"type": "integer", "default": 50},
                "page": {"type": "integer", "default": 1},
                "params": {"type": "object", "description": "Extra grid parameters"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "opnsense_guarded_change",
        "description": (
            "Write ONE change, commit it, verify the API and any checks still answer, and "
            "restore the previous configuration if they do not. MUTATES the firewall. "
            "Prefer this over opnsense_post for anything that could break connectivity. It "
            "cannot roll back if the API itself becomes unreachable."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "The write, e.g. 'firewall/filter/add_rule'"},
                "args": {"type": "array", "items": {"type": "string"}},
                "body": {"type": "object"},
                "checks": {"type": "array", "items": {"type": "string"},
                           "description": "host:port TCP services that must stay reachable"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "opnsense_audit_config",
        "description": (
            "Review a configuration for risky settings: internet-exposed management, any-any "
            "rules, published RDP/SMB/databases, default password, unreachable rules, unused "
            "aliases. Read-only. Uses the running configuration unless config_path is given."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"config_path": {"type": "string", "description": "A saved config.xml"}},
        },
    },
    {
        "name": "opnsense_diff_config",
        "description": (
            "Semantic diff between a saved config.xml and another one, or the running "
            "configuration when new_path is omitted. Read-only; secret values are hidden."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"old_path": {"type": "string"}, "new_path": {"type": "string"}},
            "required": ["old_path"],
        },
    },
    {
        "name": "opnsense_post",
        "description": (
            "POST an OPNsense API endpoint. MUTATES the firewall. A write only edits "
            "config.xml — it is not live until you POST the controller's apply or "
            "reconfigure endpoint, which this tool names in its response. Use dry_run "
            "first to preview. Back up before changing filter rules on a remote box."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "args": {"type": "array", "items": {"type": "string"}},
                "body": {"type": "object", "description": "JSON body, usually {'rule': {...}}"},
                "dry_run": {"type": "boolean", "default": False},
            },
            "required": ["path"],
        },
    },
    {
        "name": "opnsense_backup_config",
        "description": "Download the running config.xml. Do this before any risky change.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "out_path": {"type": "string", "default": "config-backup.xml"},
            },
        },
    },
    {
        "name": "opnsense_probe",
        "description": "Check connectivity, authentication, firmware version and interfaces.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


# Hints clients use to decide which calls need a confirmation prompt.
for _tool in TOOLS:
    _writes = _tool["name"] in ("opnsense_post", "opnsense_guarded_change")
    _tool["annotations"] = {
        # opnsense_get stays unmarked: a few OPNsense actions change state on GET.
        "readOnlyHint": not _writes and _tool["name"] not in ("opnsense_get", "opnsense_backup_config"),
        "destructiveHint": _writes,
    }


def tool_find(a):
    query = str(a.get("query", ""))
    limit = int(a.get("limit") or 40)
    hits, mode = opn.search_endpoints(query, a.get("module"))
    if not hits:
        return f"No endpoint matches {query!r}."

    note = {"exact": "",
            "concept": " (matched by concept — these controllers implement it)",
            "partial": " (partial — no endpoint matched every term)"}[mode]
    lines = [f"{len(hits)} match(es){note}"]
    for r in hits[:limit]:
        extra = f"  camel: {r['camel']}" if r["camel"] else ""
        params = f"  params: {r['p']}" if r["p"] else ""
        lines.append(f"{r['m']:9} /api/{r['mod']}/{r['ctl']}/{r['cmd']}{params}{extra}")
    if len(hits) > limit:
        lines.append(f"... {len(hits) - limit} more")
    return "\n".join(lines)


def tool_describe(a):
    spec = str(a.get("controller", "")).strip("/").split("/")
    if len(spec) != 2:
        return "Give module/controller, e.g. 'firewall/filter'."
    mod, ctl = spec
    rows = [r for r in opn.load_index()["endpoints"] if r["mod"] == mod and r["ctl"] == ctl]
    if not rows:
        return opn.suggest(mod)
    lines = [f"/api/{mod}/{ctl}/ — {len(rows)} commands"]
    for r in rows:
        extra = f"  camel: {r['camel']}" if r["camel"] else ""
        params = f"  params: {r['p']}" if r["p"] else ""
        note = "  [inherited]" if r.get("inherited") else ""
        lines.append(f"  {r['m']:9} {r['cmd']}{params}{extra}{note}")
    target = opn.resolve_apply(mod, ctl)
    if target:
        lines.append(f"\nCommit changes with: POST /api/{target}")
    return "\n".join(lines)


def require_writable(path, args=None):
    path, args = opn.split_path(path, args)
    row = opn.index_lookup(path)
    if readonly() and (row is None or opn.is_write(row, args)):
        raise opn.ApiError(
            "refused: this server runs with OPNSENSE_MCP_READONLY=1, so writes are "
            "disabled. Unset it to allow changes."
        )


def tool_get(a):
    path = str(a["path"])
    require_writable(path, a.get("args"))
    payload = opn.request("GET", path, a.get("args") or [])
    raw = payload.get("_raw") if isinstance(payload, dict) else None
    if raw and "<opnsense" in raw:
        # A whole configuration would put every password and key in the transcript.
        text, count = config_tools.redact(raw)
        return f"{text}\n({count} secrets removed; use opnsense_backup_config for a full copy)"
    return json.dumps(payload, indent=2, ensure_ascii=False)


def tool_search(a):
    params = a.get("params") or {}
    payload = opn.search_rows(str(a["path"]), str(a.get("phrase") or ""),
                              int(a.get("limit") or 50), int(a.get("page") or 1), params)
    return opn.format_rows(payload, a.get("fields"))


def tool_post(a):
    path = str(a["path"])
    if a.get("dry_run"):
        return opn.preview(path, a.get("args"), a.get("body"))
    require_writable(path, a.get("args"))
    payload = opn.request("POST", path, a.get("args") or [], body=a.get("body"))
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    if opn.failed(payload):
        raise opn.ApiError("OPNsense reported a failure, so this did not take effect:\n" + text)
    target = opn.commit_step(path)
    if target:
        text += (f"\n\nSaved to config.xml only — NOT live yet. Commit with:\n"
                 f"  opnsense_post(path=\"{target}\")")
    return text


def tool_guard(a):
    path = str(a["path"])
    require_writable(path, a.get("args"))
    outcome = opn.guarded_change(path, a.get("args"), a.get("body"), a.get("checks") or [])
    text = json.dumps(outcome, indent=2, ensure_ascii=False)
    if outcome["outcome"] != "applied":
        raise opn.ApiError("the change is not in effect as requested:\n" + text)
    return text


def tool_backup(a):
    out = str(a.get("out_path") or "config-backup.xml")
    text = opn.download_config()
    opn.save_private(out, text)
    return f"Saved {out} ({len(text)} bytes). It contains secrets: do not read it back or commit it."


def tool_audit(a):
    findings = config_tools.audit(opn.read_config(a.get("config_path")))
    return config_tools.format_audit(findings)


def tool_diff(a):
    rows = config_tools.diff(opn.read_config(str(a["old_path"])), opn.read_config(a.get("new_path")))
    return config_tools.format_diff(rows)


def tool_probe(a):
    fw = opn.request("GET", "core/firmware/status", [])
    info = {
        "url": opn.base_url(),
        "product": fw.get("product_version") or fw.get("product_id"),
        "status": fw.get("status"),
        "endpoints_indexed": opn.load_index()["count"],
        "readonly_mode": readonly(),
    }
    return json.dumps(info, indent=2, ensure_ascii=False)


HANDLERS = {
    "opnsense_find_endpoint": tool_find,
    "opnsense_describe_controller": tool_describe,
    "opnsense_get": tool_get,
    "opnsense_search": tool_search,
    "opnsense_post": tool_post,
    "opnsense_guarded_change": tool_guard,
    "opnsense_audit_config": tool_audit,
    "opnsense_diff_config": tool_diff,
    "opnsense_backup_config": tool_backup,
    "opnsense_probe": tool_probe,
}


# --------------------------------------------------------------------------- jsonrpc


def result(rid, payload):
    return {"jsonrpc": "2.0", "id": rid, "result": payload}


def error(rid, code, message):
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def handle(msg):
    """Return a response dict, or None for notifications."""
    method, rid = msg.get("method"), msg.get("id")

    if method == "initialize":
        asked = (msg.get("params") or {}).get("protocolVersion")
        return result(rid, {
            "protocolVersion": asked if asked in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
        })

    if method in ("notifications/initialized", "initialized", "notifications/cancelled"):
        return None

    if method == "ping":
        return result(rid, {})

    if method == "tools/list":
        return result(rid, {"tools": TOOLS})

    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        fn = HANDLERS.get(name)
        if fn is None:
            return error(rid, -32602, f"unknown tool: {name}")
        try:
            text = fn(params.get("arguments") or {})
            return result(rid, {"content": [{"type": "text", "text": text}],
                                "isError": False})
        except (opn.ApiError, config_tools.ConfigError) as exc:
            # Tool-level failures go back as results so the model can react,
            # rather than as protocol errors the client may swallow.
            return result(rid, {"content": [{"type": "text", "text": f"error: {exc}"}],
                                "isError": True})
        except Exception as exc:  # noqa: BLE001
            return result(rid, {"content": [{"type": "text",
                                             "text": f"unexpected error: {exc!r}"}],
                                "isError": True})

    if rid is None:
        return None
    return error(rid, -32601, f"method not found: {method}")


def serve(stdin=None, stdout=None):
    opn.use_utf8()  # MCP requires UTF-8; Windows pipes default to a legacy code page
    opn.load_dotenv(os.environ.get("OPNSENSE_ENV_FILE"))
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            stdout.write(json.dumps(error(None, -32700, "parse error")) + "\n")
            stdout.flush()
            continue
        response = handle(msg)
        if response is not None:
            stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            stdout.flush()


def selftest():
    """Exercise the protocol and the offline tools without a firewall."""
    checks = []

    r = handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05"}})
    checks.append(("initialize echoes the client's protocol",
                   r["result"]["protocolVersion"] == "2024-11-05"))

    checks.append(("initialized notification returns nothing",
                   handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None))

    r = handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = [t["name"] for t in r["result"]["tools"]]
    checks.append(("tools/list returns 10 tools", len(names) == 10))
    checks.append(("every tool has a handler", all(n in HANDLERS for n in names)))

    r = handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "opnsense_find_endpoint",
                           "arguments": {"query": "port forward"}}})
    checks.append(("find locates d_nat", "d_nat" in r["result"]["content"][0]["text"]))

    r = handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "opnsense_describe_controller",
                           "arguments": {"controller": "firewall/d_nat"}}})
    text = r["result"]["content"][0]["text"]
    checks.append(("describe names the commit endpoint",
                   "firewall/filter/apply" in text))

    r = handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "opnsense_post",
                           "arguments": {"path": "firewall/filter/add_rule",
                                         "body": {"rule": {}}, "dry_run": True}}})
    checks.append(("dry run names the commit step",
                   "firewall/filter/apply" in r["result"]["content"][0]["text"]))

    os.environ["OPNSENSE_MCP_READONLY"] = "1"
    r = handle({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": {"name": "opnsense_post",
                           "arguments": {"path": "firewall/filter/apply"}}})
    checks.append(("readonly mode blocks writes", r["result"]["isError"] is True))
    del os.environ["OPNSENSE_MCP_READONLY"]

    r = handle({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": {"name": "nope", "arguments": {}}})
    checks.append(("unknown tool is a protocol error", "error" in r))

    r = handle({"jsonrpc": "2.0", "id": 8, "method": "tools/call",
                "params": {"name": "opnsense_get",
                           "arguments": {"path": "firewall/dnat/search_rule"}}})
    checks.append(("bad endpoint returns a suggestion, not a crash",
                   r["result"]["isError"] and "d_nat" in r["result"]["content"][0]["text"]))

    bad = [n for n, ok in checks if not ok]
    for name, ok in checks:
        print(("  PASS  " if ok else "  FAIL  ") + name)
    print("\n%d/%d passed" % (len(checks) - len(bad), len(checks)))
    return 1 if bad else 0


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    serve()
