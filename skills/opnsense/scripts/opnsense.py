#!/usr/bin/env python3
"""opnsense.py — OPNsense REST API client for agents. Standard library only.

Credentials are read from the environment, or from a .env file:

    OPNSENSE_URL=https://192.168.1.1        (or OPNSENSE_HOST=192.168.1.1)
    OPNSENSE_KEY=...
    OPNSENSE_SECRET=...
    OPNSENSE_INSECURE=1                     (self-signed certificate)

Subcommands:
    probe                      check connectivity, auth and firmware version
    find <terms...>            search the bundled endpoint index
    show <module>/<controller> list every command of one controller
    get <path> [args...]       GET  /api/<path>/<args...>
    post <path> [args...]      POST /api/<path>/<args...>  (body via --data)
    search <path> [phrase]     query a grid and print it as a compact table
    guard <path> [args...]     write, commit, verify, and revert if verification fails
    backup [--out FILE]        download the running config.xml
    audit [FILE]               review a configuration for risky settings
    diff OLD [NEW]             semantic diff of two configurations, secrets hidden
    redact FILE [--out FILE]   strip secrets so a configuration can be shared

Every request is validated against the bundled endpoint index first, so a
mistyped endpoint fails with a suggestion instead of a bare 404.
"""
from __future__ import annotations

import argparse
import base64
import difflib
import http.client
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_tools  # noqa: E402

INDEX_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "endpoints.json")

# Controllers whose changes are committed by a different controller.
SPECIAL_APPLY = {
    ("firewall", "filter"): "firewall/filter/apply",
    ("firewall", "d_nat"): "firewall/filter/apply",
    ("firewall", "source_nat"): "firewall/filter/apply",
    ("firewall", "one_to_one"): "firewall/filter/apply",
    ("firewall", "npt"): "firewall/filter/apply",
    ("firewall", "category"): "firewall/alias/reconfigure",
}

# Commands that ARE the commit step — they never need a follow-up apply.
COMMIT_COMMANDS = {"apply", "reconfigure", "reload", "restart", "start", "stop",
                   "reload_rules"}

# Actions that change something although the source does not insist on POST, so
# the method alone cannot tell them apart from reads.
UNGUARDED_WRITES = {"automation", "del", "deletekeytab", "dnsbl", "down", "import", "reconfigure",
                    "reload", "removekey", "resetdb", "restart", "set", "setconfig",
                    "signallcerts", "start", "stop", "sync", "up"}
# Reads that insist on POST because they take a request body.
POST_READS = {"find_references", "query_alerts", "query_pf_top", "query_states", "test_blocklist"}

# The index holds structural names only, so a search in networking vocabulary
# finds nothing: "port forward" appears nowhere in `firewall/d_nat/add_rule`.
# This maps how people describe the task onto the controllers that do it.
CONCEPTS = {
    "port forward": ["firewall/d_nat"],
    "destination nat": ["firewall/d_nat"],
    "dnat": ["firewall/d_nat"],
    "publish": ["firewall/d_nat"],
    "outbound nat": ["firewall/source_nat"],
    "source nat": ["firewall/source_nat"],
    "snat": ["firewall/source_nat"],
    "masquerade": ["firewall/source_nat"],
    "one to one": ["firewall/one_to_one"],
    "firewall rule": ["firewall/filter"],
    "block": ["firewall/filter", "unbound/settings"],
    "allow": ["firewall/filter"],
    "alias": ["firewall/alias"],
    "geoip": ["firewall/alias"],
    "blocklist": ["unbound/settings", "unbound/service"],
    "dnsbl": ["unbound/settings", "unbound/service"],
    "ad block": ["unbound/settings"],
    "dns": ["unbound/settings", "dnsmasq/settings"],
    "host override": ["unbound/settings"],
    "local dns record": ["unbound/settings"],
    "resolver": ["unbound/settings", "unbound/service"],
    "dhcp": ["kea/dhcpv4", "dnsmasq/settings"],
    "lease": ["kea/leases4", "kea/leases6", "dnsmasq/leases"],
    "reservation": ["kea/dhcpv4"],
    "static mapping": ["kea/dhcpv4", "dnsmasq/settings"],
    "vlan": ["interfaces/vlan_settings"],
    "bridge": ["interfaces/bridge_settings"],
    "lagg": ["interfaces/lagg_settings"],
    "virtual ip": ["interfaces/vip_settings"],
    "carp": ["interfaces/vip_settings", "core/hasync"],
    "high availability": ["core/hasync", "core/hasync_status"],
    "failover": ["core/hasync", "routing/settings"],
    "gateway": ["routing/settings", "routes/gateway"],
    "static route": ["routes/routes"],
    "routing": ["routes/routes", "routing/settings"],
    "vpn": ["wireguard/server", "ipsec/connections", "openvpn/instances"],
    "wireguard": ["wireguard/server", "wireguard/client"],
    "peer": ["wireguard/client"],
    "tunnel": ["wireguard/server", "ipsec/connections"],
    "bandwidth": ["trafficshaper/settings"],
    "traffic shaping": ["trafficshaper/settings"],
    "qos": ["trafficshaper/settings"],
    "rate limit": ["trafficshaper/settings"],
    "bufferbloat": ["trafficshaper/settings"],
    "ids": ["ids/settings", "ids/service"],
    "ips": ["ids/settings", "ids/service"],
    "suricata": ["ids/settings", "ids/service"],
    "intrusion": ["ids/settings", "ids/service"],
    "captive portal": ["captiveportal/settings", "captiveportal/session"],
    "guest": ["captiveportal/settings"],
    "portal template": ["captiveportal/template"],
    "voucher": ["captiveportal/voucher"],
    "user": ["auth/user", "auth/group"],
    "api key": ["auth/user", "auth/user_api_key"],
    "privilege": ["auth/priv", "auth/group"],
    "certificate": ["trust/cert", "trust/ca"],
    "backup": ["core/backup"],
    "restore": ["core/backup"],
    "rollback": ["core/backup", "core/snapshots"],
    "snapshot": ["core/snapshots"],
    "firmware": ["core/firmware"],
    "update": ["core/firmware"],
    "plugin": ["core/firmware"],
    "reboot": ["core/system", "core/firmware"],
    "log": ["diagnostics/log", "diagnostics/firewall"],
    "packet capture": ["diagnostics/packet_capture"],
    "tcpdump": ["diagnostics/packet_capture"],
    "ping": ["diagnostics/ping"],
    "traceroute": ["diagnostics/traceroute"],
    "arp": ["diagnostics/interface"],
    "state table": ["diagnostics/firewall"],
    "cpu": ["diagnostics/system"],
    "memory": ["diagnostics/system"],
    "disk": ["diagnostics/system"],
    "service status": ["core/service"],
}


def concept_targets(query: str):
    """Controllers implied by networking vocabulary in the query."""
    q = " ".join(query.lower().split())
    targets = []
    for phrase, ctls in CONCEPTS.items():
        if re.search(r"\b%s(?:e?s)?\b" % re.escape(phrase), q):
            for c in ctls:
                if c not in targets:
                    targets.append(c)
    return targets


def search_endpoints(query: str, module: str | None = None):
    """Shared search used by the CLI and the MCP server.

    Returns (rows, mode) where mode is 'exact', 'concept' or 'partial'.
    """
    rows = load_index()["endpoints"]
    pool = [r for r in rows if not module or r["mod"] == module]
    terms = [t for t in query.lower().split() if t]

    def hay(r):
        return f"{r['mod']}/{r['ctl']}/{r['cmd']} {r['camel']} {r['p']}".lower()

    exact = [r for r in pool if all(t in hay(r) for t in terms)]
    if exact:
        return exact, "exact"

    wanted = concept_targets(query)
    if wanted:
        hits = [r for r in pool if f"{r['mod']}/{r['ctl']}" in wanted]
        hits.sort(key=lambda r: (wanted.index(f"{r['mod']}/{r['ctl']}"), r["cmd"]))
        if hits:
            return hits, "concept"

    if len(terms) > 1:
        scored = []
        for r in pool:
            h = hay(r)
            score = sum(2 if t in r["mod"].lower() else 1 for t in terms if t in h)
            if score:
                scored.append((-score, r["mod"], r["ctl"], r["cmd"], r))
        scored.sort()
        if scored:
            return [s[4] for s in scored], "partial"

    return [], "exact"


class ApiError(RuntimeError):
    pass


# --------------------------------------------------------------------------- config


def load_dotenv(explicit: str | None) -> None:
    """Populate os.environ from a .env file without overriding real env vars."""
    candidates = [explicit] if explicit else [
        os.path.join(os.getcwd(), ".env"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"),
    ]
    for path in candidates:
        if not path or not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key, value = key.strip(), value.strip().strip("'\"")
                if key and key not in os.environ:
                    os.environ[key] = value
        return


def base_url() -> str:
    url = os.environ.get("OPNSENSE_URL") or os.environ.get("OPNSENSE_HOST", "")
    if not url:
        raise ApiError("set OPNSENSE_URL (or OPNSENSE_HOST) in the environment or a .env file")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url.rstrip("/")


def auth_header() -> str:
    key = os.environ.get("OPNSENSE_KEY", "")
    secret = os.environ.get("OPNSENSE_SECRET", "")
    if not key or not secret:
        raise ApiError(
            "set OPNSENSE_KEY and OPNSENSE_SECRET. The REST API rejects username/password "
            "with 401 — generate a key pair under System > Access > Users > API keys, or "
            "POST /api/auth/user/addApiKey/<username>."
        )
    token = base64.b64encode(f"{key}:{secret}".encode()).decode()
    return "Basic " + token


def ssl_context() -> ssl.SSLContext | None:
    if os.environ.get("OPNSENSE_INSECURE", "").lower() in ("1", "true", "yes"):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return None


# --------------------------------------------------------------------------- index


_INDEX_CACHE = None


def load_index() -> dict:
    global _INDEX_CACHE
    if _INDEX_CACHE is not None:
        return _INDEX_CACHE
    if not os.path.isfile(INDEX_PATH):
        raise ApiError(f"endpoint index missing at {INDEX_PATH}")
    with open(INDEX_PATH, encoding="utf-8") as fh:
        data = json.load(fh)
    _INDEX_CACHE = data
    return data


def resolve_apply(mod: str, ctl: str) -> str | None:
    """Which endpoint commits a change made on mod/ctl, derived from the index."""
    special = SPECIAL_APPLY.get((mod, ctl))
    if special:
        return special
    rows = load_index()["endpoints"]
    for cmd in ("apply", "reconfigure"):
        if any(r["mod"] == mod and r["ctl"] == ctl and r["cmd"] == cmd for r in rows):
            return f"{mod}/{ctl}/{cmd}"
    # Most modules park the commit step on a dedicated service controller.
    for other in ("service", "general", "settings"):
        for cmd in ("reconfigure", "apply"):
            if any(r["mod"] == mod and r["ctl"] == other and r["cmd"] == cmd for r in rows):
                return f"{mod}/{other}/{cmd}"
    return None


def split_path(path: str, args=None):
    """Return (module/controller/command, args), moving extra segments into args.

    Extra segments are quoted later like any other argument, so a path cannot
    climb out of the endpoint that was validated.
    """
    parts = [p for p in path.strip("/").split("/") if p]
    if parts and parts[0] == "api":
        parts = parts[1:]
    args = [str(a) for a in parts[3:]] + [str(a) for a in (args or [])]
    if any(not re.fullmatch(r"\w+", p, re.ASCII) for p in parts[:3]):
        raise ApiError(f"malformed endpoint path: {path!r}")
    if any(a in (".", "..") for a in args):
        raise ApiError("'.' and '..' are not valid URL arguments")
    return "/".join(parts[:3]), args


def missing_params(row: dict, args) -> list:
    """Required URL parameters not supplied. OPNsense answers these with a 404."""
    required = [p for p in row["p"].split(",") if p and "=" not in p]
    return required[len(args or []):]


def is_write(row: dict, args=None) -> bool:
    """Whether calling this endpoint can change the firewall."""
    cmd = row["cmd"]
    if row.get("dynamic"):
        return "clear" in (args or [])  # diagnostics/log/<module>/<scope>/clear
    if cmd.startswith("search") or cmd in POST_READS:
        return False
    return row["m"] == "POST" or cmd in UNGUARDED_WRITES


def index_lookup(path: str):
    """Return the index row for module/controller/command, or None."""
    parts = [p for p in path.strip("/").split("/") if p]
    if len(parts) < 3:
        return None
    mod, ctl = parts[0], parts[1]
    # PHP method names are case-insensitive and the router drops underscores.
    cmd = parts[2].replace("_", "").lower()
    for row in load_index()["endpoints"]:
        if row["mod"] == mod and row["ctl"] == ctl and (
                cmd == row["cmd"].replace("_", "") or row.get("dynamic")):
            return row
    return None


def suggest(path: str) -> str:
    parts = [p for p in path.strip("/").split("/") if p]
    rows = load_index()["endpoints"]
    if len(parts) >= 2:
        same = [r for r in rows if r["mod"] == parts[0] and r["ctl"] == parts[1]]
        if same:
            names = sorted({r["cmd"] for r in same})
            close = difflib.get_close_matches(parts[2] if len(parts) > 2 else "", names, 5, 0.3)
            listed = close or names[:15]
            return "commands on %s/%s: %s" % (parts[0], parts[1], ", ".join(listed))
    if parts:
        ctls = sorted({f"{r['mod']}/{r['ctl']}" for r in rows if r["mod"] == parts[0]})
        if ctls:
            return "controllers in module %s: %s" % (parts[0], ", ".join(ctls))
        mods = sorted({r["mod"] for r in rows})
        close = difflib.get_close_matches(parts[0], mods, 5, 0.3)
        if close:
            return "did you mean module: %s" % ", ".join(close)
    return "run `opnsense.py find <term>` to search all endpoints"


# --------------------------------------------------------------------------- http


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would resend the API secret to whatever host a redirect names."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ApiError(f"refused to follow a redirect to {newurl}\n"
                       "  Point OPNSENSE_URL at the final address (usually https://).")


def request(method: str, path: str, args, body=None, timeout=60, check_index=True):
    path, args = split_path(path, args)

    if check_index:
        row = index_lookup(path)
        if row is None:
            raise ApiError(
                f"unknown endpoint /api/{path}\n  {suggest(path)}\n"
                "  (if your release has an endpoint the index lacks, pass --force)")
        missing = missing_params(row, args)
        if missing:
            raise ApiError(f"/api/{path} needs {', '.join(missing)} as URL argument(s); "
                           "OPNsense answers a missing one with a misleading 404")
        if method not in row["m"].split(","):
            print(f"note: /api/{path} expects {row['m']}, sending {method}.", file=sys.stderr)

    segments = [urllib.parse.quote(a, safe="") for a in args]
    url = "/".join([base_url(), "api", path] + segments)

    data = None
    headers = {"Authorization": auth_header(), "Accept": "application/json"}
    if method == "POST":
        data = json.dumps(body if body is not None else {}).encode()
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(
        NoRedirect, urllib.request.HTTPSHandler(context=ssl_context()))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:600]
        if exc.code == 401:
            raise ApiError(
                "401 unauthorized — the API needs a key/secret pair, not the GUI password. "
                "Check the key and secret, and that the key's user is enabled."
            ) from exc
        if exc.code == 403:
            raise ApiError(f"403 forbidden on {url}\n  The key is valid, but its user lacks the "
                           f"privilege for this endpoint.\n  {detail}") from exc
        if exc.code == 404:
            raise ApiError(f"404 on {url}\n  {suggest(path)}\n  body: {detail}") from exc
        raise ApiError(f"HTTP {exc.code} on {url}\n  {detail}") from exc
    except urllib.error.URLError as exc:
        raise ApiError(
            f"cannot reach {url}: {exc.reason}\n"
            "  For a self-signed certificate set OPNSENSE_INSECURE=1."
        ) from exc
    except (OSError, http.client.HTTPException) as exc:  # timeouts and resets while reading
        raise ApiError(f"connection to {url} failed: {exc or type(exc).__name__}") from exc

    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"_raw": raw}


FAILURE_RE = re.compile(r"(failed|failure|error|not[ _]found|execute error|action not allowed)\b", re.I)


def failed(payload) -> bool:
    """True when OPNsense returned HTTP 200 but refused the change."""
    if not isinstance(payload, dict):
        return False
    for field in ("result", "status"):
        # Some controllers report through `result`, others (reconfigure, apply,
        # revert_backup) through `status`, sometimes with the reason appended.
        if FAILURE_RE.match(str(payload.get(field) or "").strip()):
            return True
    return bool(payload.get("validations"))


def download_config(timeout=60) -> str:
    payload = request("GET", "core/backup/download", ["this"], timeout=timeout)
    text = payload.get("_raw") if isinstance(payload, dict) else None
    if not str(text or "").lstrip().startswith("<?xml"):
        raise ApiError("did not receive a config.xml from the firewall: "
                       "check that the key's user may download backups")
    return text


def save_private(path: str, text: str) -> None:
    """Write a file only its owner can read: configurations contain secrets."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def search_rows(path: str, phrase="", limit=100, page=1, params=None, timeout=60) -> dict:
    """Query a grid. It must be a POST: OPNsense reads searchPhrase and rowCount
    from the POST body only, so a GET silently returns unfiltered rows."""
    body = {"current": page, "rowCount": limit, "searchPhrase": phrase, **(params or {})}
    payload = request("POST", path, [], body=body, timeout=timeout)
    if not isinstance(payload, dict) or not isinstance(payload.get("rows"), list):
        raise ApiError(f"/api/{path} did not return a grid — use get or post instead")
    return payload


DEFAULT_FIELDS = ("uuid", "enabled", "disabled", "sequence", "action", "interface", "protocol",
                  "source_net", "source_port", "destination_net", "destination_port", "target",
                  "timestamp", "severity", "process_name", "line",
                  "name", "type", "content", "hostname", "address", "description", "descr")


def format_rows(payload: dict, fields=None) -> str:
    rows = payload["rows"]
    total = payload.get("total", len(rows))
    if not rows:
        return f"no rows (total {total})"
    if not fields:
        fields = [f for f in DEFAULT_FIELDS if any(r.get(f) not in (None, "") for r in rows)]
        fields = fields or [k for k in rows[0] if not k.startswith("%")][:8]
    lines = ["\t".join(fields)]
    for row in rows:
        # "%field" is the human-readable form OPNsense adds next to a raw key.
        cells = [str(row.get(f, "") if row.get(f) is not None else "") for f in fields]
        lines.append("\t".join(" ".join(c.split()) for c in cells))
    lines.append(f"({len(rows)} of {total} rows)")
    return "\n".join(lines)


# --------------------------------------------------------------------------- guarded change


def revisions(timeout=60) -> list:
    """Stored configuration revisions, newest first. The newest IS the running one."""
    payload = request("GET", "core/backup/backups", ["this"], timeout=timeout)
    return [i["id"] for i in (payload.get("items") or [])] if isinstance(payload, dict) else []


def parse_check(spec: str):
    host, sep, port = spec.rpartition(":")
    if not sep or not host or not port.isdigit():
        raise ApiError(f"--check expects host:port, got {spec!r}")
    return host.strip("[]"), int(port)


def tcp_open(host: str, port: int, timeout=3) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def guarded_change(path: str, args=None, body=None, checks=(), wait=10, timeout=60,
                   log=lambda line: None) -> dict:
    """Write, commit and verify one change; restore the previous revision if it fails.

    The rollback travels over the same API, so it repairs a broken service or a
    blocked path but cannot help once the API itself is unreachable.
    """
    path, args = split_path(path, args)
    row = index_lookup(path)
    if row is None:
        raise ApiError(f"unknown endpoint /api/{path}\n  {suggest(path)}")
    commit = resolve_apply(row["mod"], row["ctl"])
    if not is_write(row) or row["cmd"] in COMMIT_COMMANDS or not commit:
        raise ApiError(f"/api/{path} is not a change with a separate commit step")
    targets = [parse_check(c) for c in checks]
    dead = [f"{h}:{p}" for h, p in targets if not tcp_open(h, p)]
    if dead:
        raise ApiError(f"already unreachable before the change: {', '.join(dead)}. Nothing was sent.")

    stored = revisions(timeout)
    if not stored:
        raise ApiError("no stored revision to return to, so nothing was sent. "
                       "The key needs access to core/backup.")
    baseline = stored[0]
    log(f"baseline revision: {baseline}")

    def latest_revision() -> str:
        """Newest revision, riding out the short outage a reconfigure can cause."""
        deadline = time.monotonic() + wait
        while True:
            try:
                return revisions(min(timeout, 10))[0]
            except (ApiError, IndexError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(1)

    def committed() -> bool:
        return not failed(request("POST", commit, [], timeout=timeout))

    reply = request("POST", path, args, body=body, timeout=timeout)
    if failed(reply):
        return {"outcome": "refused", "response": reply, "baseline": baseline}
    ours = None
    try:
        ours = latest_revision()
        log(f"saved as {ours}; committing through {commit}")
        problem = "" if committed() else f"{commit} reported a failure"
        deadline = time.monotonic() + wait
        while not problem:
            # A fresh connection each time: pf keeps old states alive under the old rules.
            latest_revision()
            dead = [f"{h}:{p}" for h, p in targets if not tcp_open(h, p)]
            if not dead:
                return {"outcome": "applied", "response": reply, "baseline": baseline,
                        "verified": ["api"] + list(checks)}
            if time.monotonic() >= deadline:
                problem = "unreachable after the change: " + ", ".join(dead)
            else:
                time.sleep(1)
    except (ApiError, IndexError) as exc:
        problem = str(exc)

    log(f"verification failed: {problem}")
    result = {"response": reply, "baseline": baseline, "problem": problem}
    manual = (f"restore {baseline} by hand: console menu option 13, or "
              f"`post core/backup/revert_backup {baseline}` followed by `post {commit}`")
    try:
        if ours is None or latest_revision() != ours:
            return {**result, "outcome": "rollback_failed", "action":
                    "someone else may have changed the configuration since, so nothing was "
                    "reverted; " + manual}
        if failed(request("POST", "core/backup/revert_backup", [baseline], timeout=timeout)) \
                or not committed():
            return {**result, "outcome": "rollback_failed", "action": manual}
    except (ApiError, IndexError) as exc:
        return {**result, "outcome": "rollback_failed", "action": f"{manual} ({exc})"}
    return {**result, "outcome": "rolled_back"}


# --------------------------------------------------------------------------- commands


def emit(payload, raw=False):
    if raw and isinstance(payload, dict) and "_raw" in payload:
        sys.stdout.write(payload["_raw"])
        return
    json.dump(payload, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


def cmd_find(ns):
    query = " ".join(ns.terms)
    hits, mode = search_endpoints(query, ns.module)

    if ns.json:
        emit(hits)
        return 0 if hits else 1
    if not hits:
        print("no endpoint matches %s" % query)
        return 1
    if mode == "concept":
        print("matched by concept — controllers that implement %r:\n" % query)
    elif mode == "partial":
        print("no endpoint matches all of %s — closest by partial match:\n" % query)
    for row in hits[: ns.limit]:
        alias = f"  (camel: {row['camel']})" if row["camel"] else ""
        params = f"  params: {row['p']}" if row["p"] else ""
        print(f"{row['m']:9} /api/{row['mod']}/{row['ctl']}/{row['cmd']}{params}{alias}")
    if len(hits) > ns.limit:
        print(f"... {len(hits) - ns.limit} more (raise --limit)")
    return 0


def cmd_show(ns):
    target = ns.controller.strip("/").split("/")
    if len(target) != 2:
        print("usage: show <module>/<controller>", file=sys.stderr)
        return 2
    mod, ctl = target
    rows = [r for r in load_index()["endpoints"] if r["mod"] == mod and r["ctl"] == ctl]
    if not rows:
        print(suggest(mod), file=sys.stderr)
        return 1
    print(f"/api/{mod}/{ctl}/ — {len(rows)} commands")
    for row in rows:
        alias = f"  (camel: {row['camel']})" if row["camel"] else ""
        params = f"  params: {row['p']}" if row["p"] else ""
        note = "  [inherited]" if row.get("inherited") else ""
        print(f"  {row['m']:9} {row['cmd']}{params}{alias}{note}")
    apply_to = resolve_apply(mod, ctl)
    if apply_to:
        print(f"\ncommit changes with: POST /api/{apply_to}")
    return 0


def read_body(spec):
    if spec is None:
        return None
    try:
        if spec.startswith("@"):
            with open(spec[1:], encoding="utf-8") as fh:
                return json.load(fh)
        return json.loads(spec)
    except FileNotFoundError as exc:
        raise ApiError(f"--data file not found: {spec[1:]}") from exc
    except json.JSONDecodeError as exc:
        where = spec[1:] if spec.startswith("@") else "--data argument"
        raise ApiError(
            f"invalid JSON in {where}: {exc}\n"
            "  Shell quoting mangles inline JSON easily — prefer --data @file.json."
        ) from exc


def cmd_get(ns):
    payload = request("GET", ns.path, ns.args, timeout=ns.timeout, check_index=not ns.force)
    emit(payload, ns.raw)
    return 1 if failed(payload) else 0


def commit_step(path: str):
    """Endpoint that must follow this one, or None for reads and commit steps."""
    path, _ = split_path(path)
    mod, ctl, cmd = (path.split("/") + ["", "", ""])[:3]
    row = index_lookup(path)
    if cmd in COMMIT_COMMANDS or (row and not is_write(row)):
        return None
    return resolve_apply(mod, ctl)


def preview(path: str, args, body, check_index=True) -> str:
    """Describe a POST without sending it, after the same validation."""
    clean, args = split_path(path, args)
    row = index_lookup(clean)
    if check_index:
        if row is None:
            raise ApiError(f"unknown endpoint /api/{clean}\n  {suggest(clean)}")
        if missing_params(row, args):
            raise ApiError(f"/api/{clean} needs {', '.join(missing_params(row, args))} "
                           "as URL argument(s)")
    lines = ["DRY RUN  POST /api/" + "/".join([clean] + args),
             "body: " + json.dumps(body if body is not None else {}, ensure_ascii=False)]
    if commit_step(clean):
        lines.append(f"then commit: POST /api/{commit_step(clean)}")
    return "\n".join(lines)


def cmd_post(ns):
    body = read_body(ns.data)
    apply_to = commit_step(ns.path)

    if ns.dry_run:
        print(preview(ns.path, ns.args, body, check_index=not ns.force))
        return 0

    payload = request("POST", ns.path, ns.args, body=body, timeout=ns.timeout,
                      check_index=not ns.force)
    emit(payload, ns.raw)
    if failed(payload):
        print("\nrefused: OPNsense reported a failure, so this did NOT take effect.",
              file=sys.stderr)
        return 1
    if apply_to:
        print(f"\nsaved to config.xml only — NOT live yet. Commit with:"
              f"\n  opnsense.py post {apply_to}", file=sys.stderr)
    return 0


def cmd_probe(ns):
    out = {"url": base_url()}
    fw = request("GET", "core/firmware/status", [], timeout=ns.timeout)
    out["product"] = fw.get("product_version") or fw.get("product_id")
    out["status"] = fw.get("status")
    ifaces = request("GET", "interfaces/overview/interfaces_info", [], timeout=ns.timeout)
    rows = ifaces.get("rows", ifaces if isinstance(ifaces, list) else [])
    out["interfaces"] = [
        {"device": r.get("device"), "identifier": r.get("identifier"),
         "status": r.get("status"), "addresses": r.get("addr4") or r.get("ipv4")}
        for r in rows
    ] if isinstance(rows, list) else rows
    out["endpoints_indexed"] = load_index()["count"]
    emit(out)
    return 0


def cmd_backup(ns):
    text = download_config(ns.timeout)
    save_private(ns.out, text)
    print(f"saved {ns.out}  ({len(text)} bytes)")
    return 0


def cmd_search(ns):
    params = {}
    for item in ns.param:
        key, sep, val = item.partition("=")
        if not sep:
            raise ApiError(f"--param expects key=value, got {item!r}")
        params[key] = val
    payload = search_rows(ns.path, " ".join(ns.phrase), ns.limit, ns.page, params, ns.timeout)
    if ns.json:
        emit(payload)
    else:
        print(format_rows(payload, ns.fields.split(",") if ns.fields else None))
    return 0 if payload["rows"] else 1


def cmd_guard(ns):
    result = guarded_change(ns.path, ns.args, read_body(ns.data), ns.check, ns.wait, ns.timeout,
                            log=lambda line: print(line, file=sys.stderr))
    emit(result)
    return 0 if result["outcome"] == "applied" else 1


def read_config(path, timeout=60) -> str:
    """A configuration from a file, or the running one when no file is given."""
    if path is None:
        return download_config(timeout)
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise ApiError(f"cannot read {path}: {exc}") from exc


def cmd_audit(ns):
    findings = config_tools.audit(read_config(ns.file, ns.timeout))
    if ns.json:
        emit(findings)
    else:
        print(config_tools.format_audit(findings))
    if not ns.fail_on:
        return 0
    limit = config_tools.SEVERITIES.index(ns.fail_on)
    return int(any(config_tools.SEVERITIES.index(f["severity"]) <= limit for f in findings))


def cmd_diff(ns):
    rows = config_tools.diff(read_config(ns.old), read_config(ns.new, ns.timeout))
    if ns.json:
        emit(rows)
    else:
        print(config_tools.format_diff(rows))
    return 0


def cmd_redact(ns):
    text, count = config_tools.redact(read_config(ns.file))
    if ns.out:
        save_private(ns.out, text)
        print(f"saved {ns.out}  ({count} secrets removed)")
    else:
        sys.stdout.write(text)
    return 0


# --------------------------------------------------------------------------- cli


def build_parser():
    p = argparse.ArgumentParser(prog="opnsense.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--env", help="path to a .env file with credentials")
    p.add_argument("--timeout", type=int, default=60)
    p.add_argument("--raw", action="store_true", help="print non-JSON responses verbatim")
    sub = p.add_subparsers(dest="cmd", required=True)

    f = sub.add_parser("find", help="search the bundled endpoint index")
    f.add_argument("terms", nargs="+")
    f.add_argument("--module")
    f.add_argument("--limit", type=int, default=40)
    f.add_argument("--json", action="store_true")
    f.set_defaults(func=cmd_find)

    s = sub.add_parser("show", help="list all commands of one controller")
    s.add_argument("controller")
    s.set_defaults(func=cmd_show)

    g = sub.add_parser("get", help="GET an endpoint")
    g.add_argument("path")
    g.add_argument("args", nargs="*")
    g.add_argument("--force", action="store_true", help="skip index validation")
    g.set_defaults(func=cmd_get)

    o = sub.add_parser("post", help="POST an endpoint")
    o.add_argument("path")
    o.add_argument("args", nargs="*")
    o.add_argument("--data", help="JSON string, or @file.json")
    o.add_argument("--dry-run", action="store_true")
    o.add_argument("--force", action="store_true", help="skip index validation")
    o.set_defaults(func=cmd_post)

    b = sub.add_parser("backup", help="download the running config.xml")
    b.add_argument("--out", default="config-backup.xml")
    b.set_defaults(func=cmd_backup)

    q = sub.add_parser("search", help="query a search_* grid as a compact table")
    q.add_argument("path")
    q.add_argument("phrase", nargs="*")
    q.add_argument("--fields", help="comma-separated columns")
    q.add_argument("--limit", type=int, default=100)
    q.add_argument("--page", type=int, default=1)
    q.add_argument("--param", action="append", default=[], metavar="KEY=VALUE",
                   help="extra grid parameter, e.g. interface=wan or show_all=1")
    q.add_argument("--json", action="store_true")
    q.set_defaults(func=cmd_search)

    c = sub.add_parser("guard", help="write, commit, verify; revert if verification fails")
    c.add_argument("path")
    c.add_argument("args", nargs="*")
    c.add_argument("--data", help="JSON string, or @file.json")
    c.add_argument("--check", action="append", default=[], metavar="HOST:PORT",
                   help="TCP service that must stay reachable from here (repeatable)")
    c.add_argument("--wait", type=int, default=10, help="seconds to let checks recover")
    c.set_defaults(func=cmd_guard)

    a = sub.add_parser("audit", help="review a config.xml, or the running one")
    a.add_argument("file", nargs="?")
    a.add_argument("--fail-on", choices=config_tools.SEVERITIES)
    a.add_argument("--json", action="store_true")
    a.set_defaults(func=cmd_audit)

    d = sub.add_parser("diff", help="compare two config.xml files, secrets hidden")
    d.add_argument("old")
    d.add_argument("new", nargs="?", help="defaults to the running configuration")
    d.add_argument("--json", action="store_true")
    d.set_defaults(func=cmd_diff)

    r = sub.add_parser("redact", help="remove secrets from a config.xml")
    r.add_argument("file")
    r.add_argument("--out")
    r.set_defaults(func=cmd_redact)

    pr = sub.add_parser("probe", help="check connectivity, auth and version")
    pr.set_defaults(func=cmd_probe)
    return p


def use_utf8() -> None:
    """Windows consoles and pipes default to a legacy code page, which garbles
    or rejects any non-ASCII rule description."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")


def main(argv=None):
    use_utf8()
    ns = build_parser().parse_args(argv)
    if ns.cmd not in ("find", "show", "redact"):
        load_dotenv(ns.env)
    try:
        return ns.func(ns)
    except (ApiError, config_tools.ConfigError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
