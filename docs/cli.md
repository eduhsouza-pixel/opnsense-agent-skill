# CLI reference

`skills/opnsense/scripts/opnsense.py` — Python 3.8+, standard library only.

```
usage: opnsense.py [-h] [--env ENV] [--timeout TIMEOUT] [--raw]
                   {find,show,get,post,search,guard,audit,diff,redact,backup,probe} ...
```

| Global option | Meaning |
| --- | --- |
| `--env PATH` | Read credentials from this `.env` instead of searching |
| `--timeout N` | Request timeout in seconds (default 60) |
| `--raw` | Print non-JSON responses verbatim instead of wrapping them |

## Credentials

Read from the environment, or from a `.env` in the working directory or beside
the script. Real environment variables win over the file.

| Variable | Required | Notes |
| --- | --- | --- |
| `OPNSENSE_URL` | yes | `https://192.168.1.1`. `OPNSENSE_HOST` also accepted; scheme defaults to `https://` |
| `OPNSENSE_KEY` | yes | API key — used as the Basic-auth username |
| `OPNSENSE_SECRET` | yes | API secret — used as the Basic-auth password |
| `OPNSENSE_INSECURE` | no | `1` skips certificate verification, needed for the default self-signed cert |

The REST API rejects GUI usernames and passwords with 401. Create a key pair at
*System > Access > Users > API keys*, or
`POST /api/auth/user/addApiKey/<username>` if you already have one. The secret
is displayed once and is not stored on the firewall.

`find`, `show`, `redact`, and `audit` or `diff` on files work with no credentials
at all.

---

## probe

```bash
opnsense.py probe
```

Confirms the URL resolves, the credentials authenticate, and reports the
firmware version plus interface summary. Run it first when anything is not
behaving.

## find

```bash
opnsense.py find <terms...> [--module MOD] [--limit N] [--json]
```

Searches the offline endpoint index. Matching happens in three tiers,
and the output tells you which one produced the result:

1. **exact** — every term appears in the endpoint's module, controller, command
   or parameters.
2. **concept** — the query uses networking vocabulary that maps to controllers.
   `port forward`, `blocklist`, `bufferbloat`, `api key`, `lease`, `carp` and
   about seventy others resolve this way, because the index holds structural
   names only and "port forward" appears nowhere inside `firewall/d_nat/add_rule`.
3. **partial** — no endpoint matched every term, so results are ranked by how
   many matched, with a term naming a module weighted higher. This is what
   rescues `wireguard peer`, since WireGuard calls a peer a "client".

```bash
$ opnsense.py find port forward --limit 4
matched by concept — controllers that implement 'port forward':

POST      /api/firewall/d_nat/add_rule  (camel: addRule)
POST      /api/firewall/d_nat/apply
POST      /api/firewall/d_nat/del_rule  params: $uuid  (camel: delRule)
GET       /api/firewall/d_nat/get_rule  params: $uuid=null  (camel: getRule)
... 5 more (raise --limit)
```

`--json` emits the raw index rows, for scripting. Exit code is 1 when nothing
matched.

## show

```bash
opnsense.py show <module>/<controller>
```

Lists every command on one controller with its HTTP method, positional
parameters and camelCase alias, then names the endpoint that commits changes for
that controller.

```bash
$ opnsense.py show firewall/d_nat
/api/firewall/d_nat/ — 16 commands
  POST      add_rule  (camel: addRule)
  POST      apply  [inherited]
  POST      del_rule  params: $uuid  (camel: delRule)
  GET       get_rule  params: $uuid=null  (camel: getRule)
  ...
commit changes with: POST /api/firewall/filter/apply
```

Commands marked `[inherited]` come from a base class; the official reference
leaves them out.

## get

```bash
opnsense.py get <path> [args...] [--force]
```

`path` is `module/controller/command`; extra positional arguments become URL
segments.

```bash
opnsense.py get firewall/alias/get_item 5f0b...c3
opnsense.py get core/backup/diff this config-<new>.xml config-<old>.xml
```

## search

```bash
opnsense.py search <path> [phrase...] [--fields a,b] [--limit N] [--page N]
                   [--param KEY=VALUE] [--json]
```

Queries a `search_*` grid and prints tab-separated rows. Rows must contain every
word of the phrase. Exit code is 1 when nothing matched.

```bash
opnsense.py search firewall/alias/search_item blocked
opnsense.py search firewall/filter/search_rule --param interface=wan
opnsense.py search diagnostics/log/core/system error --limit 50
```

## post

```bash
opnsense.py post <path> [args...] [--data JSON|@file] [--dry-run] [--force]
```

```bash
opnsense.py post firewall/filter/add_rule --data @rule.json
opnsense.py post firewall/filter/toggle_rule 5f0b...c3 0
opnsense.py post firewall/filter/apply
```

After a successful write it tells you the change is not live yet and names the
commit endpoint:

```
saved to config.xml only — NOT live yet. Commit with:
  opnsense.py post firewall/filter/apply
```

`--dry-run` prints the exact request and its commit step without sending
anything.

Prefer `--data @file.json` over an inline string — shell quoting mangles JSON,
and the client says so explicitly when parsing fails.

## guard

```bash
opnsense.py guard <path> [args...] [--data JSON|@file] [--check HOST:PORT]... [--wait N]
```

Runs one change end to end: note the current revision, write, commit, and verify
that the API and every `--check` target still answer from this machine. If they do
not within `--wait` seconds (default 10), it restores the revision and commits
again.

| `outcome` | Meaning |
| --- | --- |
| `applied` | Live and verified |
| `refused` | OPNsense rejected the write; nothing was committed |
| `rolled_back` | Verification failed and the previous configuration is back |
| `rollback_failed` | Verification failed and the change is **still there**; `action` says what to do |

Only `applied` exits 0. The rollback uses the same API, so it cannot help when the
change cuts off the API itself. The commit also activates anything else already
saved but not yet committed in that module.

## audit, diff, redact

```bash
opnsense.py audit [FILE] [--fail-on high|medium|low] [--json]
opnsense.py diff OLD [NEW] [--json]
opnsense.py redact FILE [--out FILE]
```

Without `FILE`, `audit` reviews the running configuration; without `NEW`, `diff`
compares against it. `--fail-on` exits 1 when a finding is at least that severe,
for scheduled checks.

| Check | Severity | Finding |
| --- | --- | --- |
| `FW001` | high | External interface accepts any source to any destination |
| `FW002` | high | SSH or the web GUI reachable from any source |
| `NAT001` | high | RDP, SMB, SSH, a database or similar published to any source |
| `SYS001` | high | Web GUI over plain HTTP |
| `SYS002` | high | Factory default root password |
| `SYS006` | high | Packet filter disabled |
| `FW005` | medium | Rule that can never match |
| `SYS003` | medium | API key owned by root |
| `SYS004` | medium | SSH accepts passwords |
| `FW003`, `FW004` | low | Rules without description; disabled rules |
| `AL001` | low | Unused alias |
| `IF001` | low | External interface not blocking private or bogon networks |
| `SYS005`, `SYS007` | low | SSH on all interfaces; anti-lockout rule off |

The audit reads the configuration only. It does not see rules generated at load
time, and a clean result is not proof that the firewall is secure. Redaction goes
by field name and value format, so check free-text fields before sharing.

## backup

```bash
opnsense.py backup [--out FILE]
```

Downloads the running `config.xml` (default `config-backup.xml`). Do this before
any change you might need to undo. Related endpoints for rollback:
`core/backup/backups`, `core/backup/diff`, `core/backup/revert_backup`, and
`core/snapshots/*` on ZFS installs.

---

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | The firewall refused the change, a guarded change was not applied, `--fail-on` was met, or a search matched nothing |
| 2 | Configuration, connectivity or endpoint error — the message says which |

A 200 response carrying `{"result": "failed", "validations": {...}}` is treated
as the failure it is. Checking only the HTTP status will mislead you.

## Endpoint naming

Three rules explain almost every 404:

- **The controller segment is literal.** `DNatController` becomes `d_nat`.
  `firewall/dnat` does not exist. Likewise `source_nat`, `one_to_one`,
  `alias_util`, `vlan_settings`.
- **The command accepts both forms.** The reference publishes `add_rule`; the
  GUI calls `addRule`. Phalcon camelizes, so both reach `addRuleAction`.
  Case and underscores do not matter here, so `routes/routes/addroute` is also
  reachable as `add_route`.
- **URL parameters are mandatory unless `show` prints a default.** Leaving one out
  is a 404 on the firewall, so the client reports it before sending.

`--force` skips index validation entirely, for an endpoint you know exists that
the index does not carry.

## Regenerating the index

`skills/opnsense/scripts/data/endpoints.json` is built from the PHP controllers
of one OPNsense release. To rebuild it for another:

```bash
git clone --depth 1 -b stable/26.7 https://github.com/opnsense/core.git
git clone --depth 1 -b stable/26.7 https://github.com/opnsense/plugins.git
python tools/build_index.py --core core --plugins plugins --release 26.7
python -m unittest discover -s tests    # also checks every documented endpoint
```

---

## MCP tools

The same capability is available as MCP tools via
`skills/opnsense/scripts/mcp_server.py`. See
[integrations.md](integrations.md) for client configuration.

| Tool | Maps to |
| --- | --- |
| `opnsense_find_endpoint` | `find` |
| `opnsense_describe_controller` | `show` |
| `opnsense_search` | `search` |
| `opnsense_get` | `get` |
| `opnsense_post` | `post` (supports `dry_run`) |
| `opnsense_guarded_change` | `guard` |
| `opnsense_audit_config` | `audit` |
| `opnsense_diff_config` | `diff` |
| `opnsense_backup_config` | `backup` |
| `opnsense_probe` | `probe` |

`OPNSENSE_MCP_READONLY=1` refuses every call that can change the firewall, whatever its
HTTP method, while leaving the index, reads and searches working.

```bash
python skills/opnsense/scripts/mcp_server.py --selftest
```
