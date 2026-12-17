# API conventions

## URL shape

```
https://<host>/api/<module>/<controller>/<command>[/<param>[/<param>...]]
```

Auth is HTTP Basic with the API **key as username** and **secret as password**.
Only `GET` and `POST` exist. Bodies and responses are `application/json`.

## Naming — the part that breaks automation

**The controller segment is literal.** It is the PHP class name converted to
snake_case, and there is no fallback:

| PHP class | URL segment |
| --- | --- |
| `DNatController` | `d_nat` (not `dnat`, not `nat`) |
| `SourceNatController` | `source_nat` |
| `OneToOneController` | `one_to_one` |
| `AliasUtilController` | `alias_util` |
| `VlanSettingsController` | `vlan_settings` (not `vlan`) |

**The command segment accepts both forms.** The published reference lists
`add_rule`; the GUI calls `addRule`. Phalcon camelizes the action name, so both
reach `addRuleAction`. Acronyms round-trip oddly in the docs —
`get_alias_u_u_i_d` is `getAliasUUID`.

Case and underscores in the command do not matter, because PHP method names are
case-insensitive: `routes/routes/addroute` is also reachable as `add_route`.

## Methods and inherited actions

The published reference lists a "most likely" method and leaves out actions
inherited from a base class. The bundled index is built from the PHP controllers
instead (`tools/build_index.py`), so it has both right: the method is the one the
code checks for, and inherited actions such as `firewall/filter/apply` are
present, marked `[inherited]`.

`GET,POST` means the code does not insist on either. The client prints a note
when you use an unexpected method, and sends the request anyway. `--force` skips
the index for an endpoint your release has and the index lacks.

A required URL parameter left out is also a **404**, because the router rejects
the call before it reaches the controller. The client checks this beforehand.

## Discovering what the docs don't cover

1. **Browser devtools.** Open the GUI page, filter network requests by `/api/`,
   and read the real request payload. Nearly every endpoint is used by the GUI,
   so this reveals both the route and the exact body shape.
2. **On the firewall itself:**
   ```bash
   find /usr/local/opnsense/mvc/app/controllers -path "*/Api/*Controller.php"
   grep -n "public function .*Action" <path-to-controller>.php
   ```
   Remember to check the parent class too — that is where `apply` lives.

## Standard payload shapes

Controllers built on `ApiMutableModelControllerBase` share one contract.

**Search** — always `POST`. `searchPhrase`, `rowCount` and `current` are read from the
POST body only, so a `GET` returns every row and silently ignores the filter. The
`search` command does this for you. It returns a paged grid:

```json
{"current": 1, "rowCount": 20, "searchPhrase": "", "sort": {}}
```
```json
{"total": 42, "rowCount": 20, "current": 1, "rows": [{"uuid": "...", "...": "..."}]}
```

**Get one** — `GET .../get_item/<uuid>`. With no UUID it returns a blank model
with defaults, which is the reliable way to learn every field a type accepts
before writing one.

**Add / set** — `POST`, wrapped in a node named after the model:

```json
{"rule": {"interface": "lan", "action": "pass", "enabled": "1"}}
```

The wrapper name varies (`rule`, `alias`, `host`, `pipe`, `server`). Get the
blank model first and mirror its top-level key.

**Selection fields are dictionaries, not strings.** A `GET` returns
`{"lan": {"value": "LAN", "selected": 1}, "wan": {...}}`; you write back only
the selected key, comma-separated for multi-select. Round-tripping a `get`
straight into a `set` without flattening these is the most common cause of a
silent field reset.

## Responses

| Response | Meaning |
| --- | --- |
| `{"result": "saved", "uuid": "..."}` | Written to `config.xml`. Not live yet. |
| `{"result": "failed", "validations": {...}}` | Nothing written. Keys name the bad fields. |
| `{"result": "deleted"}` | Removed from `config.xml`. Not live yet. |
| `{"status": "ok"}` | An apply/reconfigure succeeded. |
| `{"status": "failed"}`, `"not_found"`, `"Error (1)"` | It did not, still with HTTP 200. `revert_backup` and `reconfigure` report this way. |
| HTTP 401 | Wrong key or secret, or GUI credentials. |
| HTTP 403 | The key is valid, but its user lacks the privilege. |
| HTTP 404 | Wrong controller segment far more often than a missing feature. |

A 200 with `result: failed` is still a failure — check the body, not just the
status code.

## Privileges

API keys inherit the privileges of the user that owns them. A key for a user
without `page-firewall-rules` gets 403 on filter endpoints even though the key
is valid. For automation, create a dedicated user with only the pages it needs
rather than reusing root.
