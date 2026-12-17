# Changelog

## 1.2.0

### Added

- `guard`: write, commit and verify one change, and restore the previous
  configuration if the API or a `--check HOST:PORT` target stops answering.
- `audit`: offline review of a `config.xml` for exposed management, any-any
  rules, published RDP/SMB/databases, default credentials, rules that can never
  match and unused aliases.
- `diff`: semantic comparison of two configurations, with secrets hidden.
- `redact`: strip passwords, hashes, private keys and tokens from a configuration.
- `search`: query a grid and print a compact table.
- Four matching MCP tools, plus read-only and destructive hints on all tools.
- System logs through `diagnostics/log/<module>/<scope>`.
- `tools/build_index.py`, which rebuilds the endpoint index from OPNsense source.
- Test suite, CI, and the `marketplace.json` the plugin install needs.

### Changed

- The endpoint index now comes from the OPNsense 26.7 source: 2514 endpoints,
  inherited actions included, with the HTTP methods the code really checks for.
- Missing URL parameters are reported before sending, instead of as a 404.

### Fixed

- Failures reported in `status` were treated as success, so a `revert_backup`
  that restored nothing exited 0.
- `OPNSENSE_MCP_READONLY` did not stop actions that change state on GET.
- `opnsense_get` on a configuration download returned every secret to the model.
- An HTTP redirect could forward the API secret to another host.
- Non-ASCII text was garbled or crashed the client and MCP server on Windows.
- The MCP server ignored `.env` files.
- Backups are now readable only by their owner on Unix, and byte-exact on Windows.
- Documentation: `d_nat` uses `disabled`/`descr` and an inverted toggle, Kea
  leases live at `kea/leases4`, firmware checks need POST, rule export is CSV, and
  a missing privilege is a 403.
