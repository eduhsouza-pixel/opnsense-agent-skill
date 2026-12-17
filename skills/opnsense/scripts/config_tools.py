#!/usr/bin/env python3
"""Offline analysis of an OPNsense config.xml: redact, diff and audit.

Standard library only, and no network access: everything here works on a backup
file, so a configuration can be reviewed without touching the firewall.
"""
from __future__ import annotations

import base64
import binascii
import re
import xml.etree.ElementTree as ET

REDACTED = "[REDACTED]"

# --------------------------------------------------------------------------- parsing


class ConfigError(ValueError):
    pass


def parse(text: str) -> ET.Element:
    try:
        root = ET.fromstring(text.strip().encode("utf-8"))
    except ET.ParseError as exc:
        raise ConfigError(f"not a readable config.xml: {exc}") from exc
    if root.tag != "opnsense":
        raise ConfigError(f"not an OPNsense configuration: root element is <{root.tag}>")
    return root


def value(node, path: str, default: str = "") -> str:
    found = node.find(path) if node is not None else None
    return (found.text or "").strip() if found is not None else default


# --------------------------------------------------------------------------- redact

SECRET_PARTS = ("pass", "secret", "psk", "privkey", "privatekey", "presharedkey", "sharedkey",
                "token", "seed", "bindpw", "community", "apikey", "accesskey", "licensekey",
                "p12", "credential", "hashkey", "authkey", "encryptionkey")
SECRET_NAMES = {"key", "keys", "prv", "pw", "pwd", "pin", "statickey", "tlskey"}
NOT_SECRET = ("bypass", "passive", "passthrough", "passwordauth")
SECRET_VALUE_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY|^\$(?:2[aby]|5|6|argon2\w*)\$")


def is_secret(tag: str, text: str) -> bool:
    text = (text or "").strip()
    if not text:
        return False
    if SECRET_VALUE_RE.search(text):
        return True
    if text.startswith("LS0tLS1"):  # base64 of "-----": PEM as stored by OPNsense
        try:
            if b"PRIVATE KEY" in base64.b64decode(text):
                return True
        except (binascii.Error, ValueError):
            return True
    name = re.sub(r"[^a-z0-9]", "", tag.lower())
    if any(part in name for part in NOT_SECRET):
        return False
    return name in SECRET_NAMES or any(part in name for part in SECRET_PARTS)


def redact(text: str):
    """Return (xml, count) with passwords, hashes, private keys and tokens removed."""
    root = parse(text)
    count = 0
    for node in root.iter():
        # API keys and similar are stored below a secret-named container.
        for child in node.iter() if is_secret(node.tag, "x") else (node,):
            if child.text and child.text.strip() and child.text != REDACTED and (
                    child is not node or is_secret(child.tag, child.text)):
                child.text = REDACTED
                count += 1
    return '<?xml version="1.0"?>\n' + ET.tostring(root, encoding="unicode") + "\n", count


# --------------------------------------------------------------------------- diff

NOISE = {"revision", "audit", "created", "updated"}
LABELS = ("name", "refid", "descr", "description", "if", "tag", "uid", "hostname")


def _identity(node) -> str:
    uuid = node.get("uuid")
    if uuid:
        return uuid
    for label in LABELS:
        found = value(node, label)
        if found:
            return f"{label}={found}"
    return ""


def flatten(root: ET.Element) -> dict:
    """Map a stable path to (tag, text). Lists are keyed by identity, not position,
    so inserting one rule does not report every later rule as changed."""
    out = {}

    def walk(node, path, hidden=False):
        tags = [c.tag for c in node]
        seen: dict = {}
        for child in node:
            if child.tag in NOISE:
                continue
            key = child.tag
            ident = _identity(child) if len(child) else ""
            if ident and (child.get("uuid") or tags.count(child.tag) > 1):
                key += f"[{ident}]"
            elif tags.count(child.tag) > 1:
                key += "[]"
            n = seen[key] = seen.get(key, 0) + 1
            here = f"{path}/{key}" + (f"#{n}" if n > 1 else "")
            if len(child):
                walk(child, here, hidden or is_secret(child.tag, "x"))
            else:
                out[here] = ("secret" if hidden else child.tag, (child.text or "").strip())

    walk(root, "")
    return out


def diff(old_text: str, new_text: str) -> list:
    """List of {change, path, old, new}. Secret values are never shown."""
    old, new = flatten(parse(old_text)), flatten(parse(new_text))

    def shown(entry):
        if entry is None:
            return None
        return REDACTED if is_secret(*entry) else entry[1]

    rows = []
    for path in sorted(old.keys() | new.keys()):
        a, b = old.get(path), new.get(path)
        if a == b or (not (a and a[1]) and not (b and b[1])):
            continue
        kind = "added" if a is None else "removed" if b is None else "changed"
        rows.append({"change": kind, "path": path, "old": shown(a), "new": shown(b)})
    return rows


def format_diff(rows) -> str:
    if not rows:
        return "no differences"
    lines = []
    for r in rows:
        if r["change"] == "added":
            lines.append(f"+ {r['path']}: {r['new']}")
        elif r["change"] == "removed":
            lines.append(f"- {r['path']}: {r['old']}")
        else:
            lines.append(f"~ {r['path']}: {r['old']} -> {r['new']}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- audit

SEVERITIES = ("high", "medium", "low")
# Password hash of root in OPNsense's shipped config.xml, i.e. the default login.
DEFAULT_ROOT_HASH = "$2y$10$YRVoF4SgskIsrXOvOQjGieB9XqHPRra9R7d80B3BZdbY/j21TwBfS"
RISKY_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 135: "MSRPC", 139: "NetBIOS", 445: "SMB",
    1433: "SQL Server", 2375: "Docker API", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB",
}
PORT_NAMES = {"ftp": 21, "ssh": 22, "telnet": 23, "http": 80, "https": 443, "ms-sql-s": 1433,
              "mysql": 3306, "rdp": 3389, "ms-wbt-server": 3389, "postgresql": 5432,
              "microsoft-ds": 445, "netbios-ssn": 139, "epmap": 135, "rfb": 5900, "vnc": 5900}


def _csv(text: str) -> list:
    return [t.strip() for t in text.split(",") if t.strip()]


def _truthy(text: str) -> bool:
    return text.lower() not in ("", "0", "no", "false")


def _mvc_rule(node) -> dict:
    return {
        "origin": "mvc", "id": node.get("uuid", ""),
        "enabled": _truthy(value(node, "enabled", "1")),
        "action": value(node, "action", "pass"), "quick": _truthy(value(node, "quick", "1")),
        "interfaces": _csv(value(node, "interface")),
        "ifnot": _truthy(value(node, "interfacenot")),
        "direction": value(node, "direction", "in"), "family": value(node, "ipprotocol", "inet"),
        "protocol": value(node, "protocol", "any").lower() or "any",
        "src": value(node, "source_net", "any") or "any",
        "src_not": _truthy(value(node, "source_not")), "sport": value(node, "source_port"),
        "dst": value(node, "destination_net", "any") or "any",
        "dst_not": _truthy(value(node, "destination_not")),
        "dport": value(node, "destination_port"),
        "gateway": value(node, "gateway"), "sequence": int(value(node, "sequence") or 0),
        "descr": value(node, "description"), "node": node,
    }


def _endpoint(node) -> tuple:
    """(network, negated, port) of a legacy <source>/<destination> element."""
    if node is None:
        return "any", False, ""
    net = value(node, "network") or value(node, "address") or "any"
    return net, node.find("not") is not None and value(node, "not", "1") != "0", value(node, "port")


def _legacy_rule(node) -> dict:
    src, dst = _endpoint(node.find("source")), _endpoint(node.find("destination"))
    return {
        "origin": "legacy", "id": node.get("uuid", ""),
        "enabled": node.find("disabled") is None or value(node, "disabled") == "0",
        "action": value(node, "type", "pass") or "pass",
        "quick": node.find("floating") is None or _truthy(value(node, "quick")),
        "interfaces": _csv(value(node, "interface")), "ifnot": False,
        "direction": value(node, "direction", "in") or "in",
        "family": value(node, "ipprotocol", "inet") or "inet",
        "protocol": value(node, "protocol", "any").lower() or "any",
        "src": src[0], "src_not": src[1], "sport": src[2],
        "dst": dst[0], "dst_not": dst[1], "dport": dst[2],
        "gateway": value(node, "gateway"), "sequence": 0, "descr": value(node, "descr"),
        "node": node,
    }


class Audit:
    def __init__(self, text: str):
        self.root = parse(text)
        self.findings: list = []
        self.aliases = {value(a, "name"): a for a in
                        self.root.iterfind("OPNsense/Firewall/Alias/aliases/alias")}
        self.external = self._external()
        mvc = [_mvc_rule(r) for r in
               self.root.iterfind("OPNsense/Firewall/Filter/rules/rule")]
        self.mvc = sorted(mvc, key=lambda r: r["sequence"])
        self.rules = self.mvc + [_legacy_rule(r) for r in self.root.iterfind("filter/rule")]

    def add(self, check, severity, title, where="", fix=""):
        self.findings.append({"check": check, "severity": severity, "title": title,
                              "where": where, "fix": fix})

    def _external(self) -> set:
        names = {"wan"}
        for node in self.root.iterfind("interfaces/*"):
            if value(node, "gateway") or value(node, "ipaddr") in ("dhcp", "pppoe", "pptp", "l2tp"):
                names.add(node.tag)
        return names

    def _ports(self, spec: str, depth=0):
        """Port numbers a spec covers as (low, high) ranges; None means any port."""
        if not spec or spec == "any":
            return None
        ranges = []
        for part in re.split(r"[,\s]+", spec):
            alias = self.aliases.get(part)
            if alias is not None and depth < 5:
                inner = self._ports(value(alias, "content"), depth + 1)
                ranges += inner or []
                continue
            bounds = [PORT_NAMES.get(p.lower(), p) for p in re.split(r"[:-]", part)] \
                if part.lower() not in PORT_NAMES else [PORT_NAMES[part.lower()]]
            if all(str(b).isdigit() for b in bounds):
                ranges.append((int(bounds[0]), int(bounds[-1])))
        return ranges

    def _hits(self, spec, port) -> bool:
        ranges = self._ports(spec)
        return ranges is None or any(lo <= port <= hi for lo, hi in ranges)

    def _where(self, rule) -> str:
        ifs = ",".join(rule["interfaces"]) or "floating"
        return f"{ifs}: {rule['descr'] or '(no description)'} {rule['id']}".strip()

    def _is_external(self, rule) -> bool:
        if not rule["interfaces"]:
            return True
        hit = bool(self.external & set(rule["interfaces"]))
        return hit != rule["ifnot"]

    # -- checks

    def rules_exposure(self):
        admin = {22: "SSH"}
        admin[int(value(self.root, "system/webgui/port") or
                  (80 if value(self.root, "system/webgui/protocol") == "http" else 443))] = "the web GUI"
        ssh_port = value(self.root, "system/ssh/port")
        if ssh_port.isdigit():
            admin.pop(22, None)
            admin[int(ssh_port)] = "SSH"
        own = {"(self)", "any"} | {f"{i}ip" for i in self.external}
        for rule in self.rules:
            if not (rule["enabled"] and rule["action"] == "pass" and rule["direction"] != "out"
                    and self._is_external(rule) and rule["src"] == "any" and not rule["src_not"]):
                continue
            if (rule["dst"] == "any" and not rule["dst_not"] and not rule["dport"]
                    and rule["protocol"] in ("any", "tcp", "udp", "tcp/udp")):
                self.add("FW001", "high", "External interface accepts any source to any destination",
                         self._where(rule), "Restrict source, destination and port, or remove the rule.")
                continue
            if rule["protocol"] not in ("any", "tcp", "tcp/udp") or not own & set(_csv(rule["dst"])):
                continue
            open_to = [label for port, label in admin.items() if self._hits(rule["dport"], port)]
            if open_to:
                self.add("FW002", "high", f"Internet can reach {' and '.join(open_to)} on the firewall",
                         self._where(rule), "Reach management through a VPN, or limit the source to an alias.")

    def port_forwards(self):
        for node in self.root.iterfind("nat/rule"):
            if _truthy(value(node, "disabled")) or (
                    node.find("disabled") is not None and value(node, "disabled") != "0"):
                continue
            src, negated, _ = _endpoint(node.find("source"))
            interfaces = set(_csv(value(node, "interface")))
            if src != "any" or negated or (interfaces and not interfaces & self.external):
                continue
            local = value(node, "local-port") or _endpoint(node.find("destination"))[2]
            names = [n for p, n in RISKY_PORTS.items() if self._hits(local, p)] if local else []
            if names:
                self.add("NAT001", "high", f"{', '.join(names)} published to the whole internet",
                         f"{value(node, 'descr') or '(no description)'} -> {value(node, 'target')}:{local}",
                         "Put the service behind a VPN, or restrict the source.")

    def rule_hygiene(self):
        bare = [r for r in self.rules if r["enabled"] and not r["descr"]]
        if bare:
            self.add("FW003", "low", f"{len(bare)} enabled rule(s) without a description",
                     ", ".join(r["id"] or "legacy" for r in bare[:5]), "Describe what each rule is for.")
        disabled = [r for r in self.rules if not r["enabled"]]
        if disabled:
            self.add("FW004", "low", f"{len(disabled)} disabled rule(s) left in the ruleset",
                     "; ".join(self._where(r) for r in disabled[:5]), "Delete rules nobody intends to re-enable.")
        # Evaluation order is only certain among rules bound to one and the same interface.
        catch_all: dict = {}
        for rule in self.mvc:
            if not rule["enabled"] or len(rule["interfaces"]) != 1 or rule["ifnot"]:
                continue
            families = ("inet", "inet6") if rule["family"] == "inet46" else (rule["family"],)
            keys = [(rule["interfaces"][0], rule["direction"], f) for f in families]
            if all(k in catch_all for k in keys):
                self.add("FW005", "medium", "Rule can never match: an earlier rule already matches everything",
                         f"{self._where(rule)} (shadowed by: {self._where(catch_all[keys[0]])})",
                         "Move it above the catch-all rule, or delete it.")
                continue
            if (rule["quick"] and rule["action"] != "match" and rule["protocol"] == "any"
                    and rule["src"] == rule["dst"] == "any" and not rule["src_not"]
                    and not rule["dst_not"] and self._unconditional(rule)):
                for k in keys:
                    catch_all.setdefault(k, rule)

    @staticmethod
    def _unconditional(rule) -> bool:
        return not any(_truthy(value(rule["node"], f)) for f in
                       ("sched", "tagged", "received-on", "os", "prio", "tos", "max-src-conn-rate"))

    def aliases_unused(self):
        tokens: dict = {}
        for node in self.root.iter():
            for token in re.findall(r"[A-Za-z0-9_]+", node.text or ""):
                tokens[token] = tokens.get(token, 0) + 1
        for name, alias in self.aliases.items():
            own = sum(re.findall(r"[A-Za-z0-9_]+", n.text or "").count(name) for n in alias.iter())
            if name and tokens.get(name, 0) <= own:
                self.add("AL001", "low", "Alias is not referenced anywhere in the configuration",
                         name, "Delete it, then check for an orphaned pf table.")

    def system(self):
        system = self.root.find("system")
        if value(system, "webgui/protocol") == "http":
            self.add("SYS001", "high", "Web GUI and API are served over plain HTTP", "system/webgui",
                     "Switch the protocol to HTTPS.")
        for user in self.root.iterfind("system/user"):
            if value(user, "name") != "root":
                continue
            if value(user, "password") == DEFAULT_ROOT_HASH:
                self.add("SYS002", "high", "root still has the factory default password", "root",
                         "Change it now.")
            keys = user.find("apikeys")
            if keys is not None and "".join(keys.itertext()).strip():
                self.add("SYS003", "medium", "root owns an API key, so that key has full control", "root",
                         "Issue keys to a dedicated user with only the privileges it needs.")
        ssh = system.find("ssh") if system is not None else None
        if ssh is not None and _truthy(value(ssh, "enabled")):
            if ssh.find("passwordauth") is not None and value(ssh, "passwordauth") != "0":
                self.add("SYS004", "medium", "SSH accepts passwords", "system/ssh",
                         "Use public keys and disable password login.")
            if not value(ssh, "interfaces"):
                self.add("SYS005", "low", "SSH listens on every interface", "system/ssh",
                         "Bind it to the management interface.")
        if system is not None and system.find("disablefilter") is not None:
            self.add("SYS006", "high", "The packet filter is disabled", "system/disablefilter",
                     "Enable it again: nothing is being filtered and NAT is off.")
        if system is not None and system.find("webgui/noantilockout") is not None:
            self.add("SYS007", "low", "The anti-lockout rule is disabled", "system/webgui/noantilockout",
                     "Confirm that an explicit rule allows management access.")

    def interfaces(self):
        for name in sorted(self.external):
            node = self.root.find(f"interfaces/{name}")
            if node is None or not _truthy(value(node, "enable")):
                continue
            missing = [label for tag, label in (("blockpriv", "private"), ("blockbogons", "bogon"))
                       if not _truthy(value(node, tag))]
            if missing:
                self.add("IF001", "low", f"External interface does not block {' or '.join(missing)} networks",
                         name, "Enable it, unless the upstream network itself uses private addresses.")

    def run(self) -> list:
        for check in (self.system, self.rules_exposure, self.port_forwards, self.interfaces,
                      self.rule_hygiene, self.aliases_unused):
            check()
        self.findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["check"]))
        return self.findings


def audit(text: str) -> list:
    return Audit(text).run()


def format_audit(findings) -> str:
    if not findings:
        return "no findings"
    lines = [", ".join(f"{sum(f['severity'] == s for f in findings)} {s}" for s in SEVERITIES), ""]
    for f in findings:
        lines.append(f"[{f['severity'].upper():6}] {f['check']}  {f['title']}")
        if f["where"]:
            lines.append(f"         at:  {f['where']}")
        lines.append(f"         fix: {f['fix']}")
    return "\n".join(lines)
