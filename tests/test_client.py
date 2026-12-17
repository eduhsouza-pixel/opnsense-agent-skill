import contextlib
import io
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "skills", "opnsense", "scripts")
sys.path[:0] = [SCRIPTS, os.path.join(ROOT, "tests")]

import mcp_server  # noqa: E402
import opnsense as opn  # noqa: E402
from fake_opnsense import FakeOPNsense  # noqa: E402

RULE = {"rule": {"interface": "lan", "action": "block", "description": "bloqueio — ação"}}


class FirewallCase(unittest.TestCase):
    def setUp(self):
        self.fw = FakeOPNsense()
        self.addCleanup(self.fw.close)
        saved = dict(os.environ)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(saved)))
        os.environ.update(OPNSENSE_URL=self.fw.url, OPNSENSE_KEY="k", OPNSENSE_SECRET="s")
        os.environ.pop("OPNSENSE_MCP_READONLY", None)

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = opn.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def tool(self, name, **arguments):
        reply = mcp_server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": name, "arguments": arguments}})["result"]
        return reply["isError"], reply["content"][0]["text"]


class Failures(FirewallCase):
    def test_failed_revert_is_not_reported_as_success(self):
        code, _, err = self.cli("post", "core/backup/revert_backup", "config-nope.xml")
        self.assertEqual(code, 1)
        self.assertIn("did NOT take effect", err)

    def test_status_values(self):
        for status in ("failed", "failure", "Error (1)", "error reloading ipfw (x)", "not_found",
                       "Action not allowed or missing\n"):
            self.assertTrue(opn.failed({"status": status}), status)
        for status in ("ok", "OK\n\n", "reverted", "running", 200, None):
            self.assertFalse(opn.failed({"status": status}), status)
        self.assertTrue(opn.failed({"result": "not found"}))

    def test_redirect_does_not_leak_the_secret(self):
        self.fw.redirect = True
        with self.assertRaisesRegex(opn.ApiError, "redirect"):
            opn.request("GET", "core/backup/backups", ["this"])

    def test_wrong_secret(self):
        os.environ["OPNSENSE_SECRET"] = "bad"
        with self.assertRaisesRegex(opn.ApiError, "401"):
            opn.request("GET", "core/backup/backups", ["this"])


class Requests(FirewallCase):
    def test_missing_url_argument_is_caught_before_sending(self):
        with self.assertRaisesRegex(opn.ApiError, r"\$uuid"):
            opn.request("POST", "firewall/filter/set_rule", [])
        self.assertEqual(self.fw.calls, [])

    def test_path_cannot_escape_the_validated_endpoint(self):
        for path in ("firewall/filter/search_rule/../add_rule", "firewall/filter/search_rule?x=1",
                     "firewall/../core/x"):
            with self.assertRaises(opn.ApiError, msg=path):
                opn.request("POST", path, [])
        self.assertEqual(self.fw.calls, [])

    def test_names_are_matched_like_the_router_does(self):
        for cmd in ("add_rule", "addRule", "addrule"):
            self.assertIsNotNone(opn.index_lookup("firewall/filter/" + cmd), cmd)
        self.assertIsNone(opn.index_lookup("firewall/dnat/add_rule"))

    def test_search_filters_and_formats(self):
        self.cli("post", "firewall/filter/add_rule", "--data", json.dumps(RULE))
        code, out, _ = self.cli("search", "firewall/filter/search_rule", "bloqueio")
        self.assertEqual(code, 0)
        self.assertIn("bloqueio — ação", out)
        self.assertEqual(self.cli("search", "firewall/filter/search_rule", "zzz")[0], 1)


class Guard(FirewallCase):
    def guard(self, **kw):
        return opn.guarded_change("firewall/filter/add_rule", [], RULE, wait=0, **kw)

    def test_applies(self):
        result = self.guard(checks=[f"127.0.0.1:{self.fw.port}"])
        self.assertEqual(result["outcome"], "applied")
        self.assertEqual(len(self.fw.live), 1)

    def test_rejected_write_is_not_committed(self):
        result = opn.guarded_change("firewall/filter/add_rule", [], {"rule": {}})
        self.assertEqual(result["outcome"], "refused")
        self.assertNotIn(("POST", "/api/firewall/filter/apply"), self.fw.calls)

    def test_lost_service_reverts_and_reloads(self):
        service = socket.create_server(("127.0.0.1", 0))
        port = service.getsockname()[1]
        self.fw.on_apply = lambda live: service.close() if live else None
        result = self.guard(checks=[f"127.0.0.1:{port}"])
        self.assertEqual(result["outcome"], "rolled_back")
        self.assertEqual((self.fw.rules, self.fw.live), ({}, {}))

    def test_short_outage_is_not_a_failure(self):
        self.fw.on_apply = lambda live: setattr(self.fw, "outages", 1)
        result = opn.guarded_change("firewall/filter/add_rule", [], RULE, wait=5)
        self.assertEqual(result["outcome"], "applied")

    def test_api_lost_for_good_is_reported(self):
        self.fw.on_apply = lambda live: setattr(self.fw, "outages", 10 ** 6)
        result = self.guard()
        self.assertEqual(result["outcome"], "rollback_failed")
        self.assertIn("config-1.xml", result["action"])

    def test_failed_revert_is_reported(self):
        self.fw.break_commit = self.fw.break_revert = True
        result = self.guard()
        self.assertEqual(result["outcome"], "rollback_failed")
        self.assertIn("config-1.xml", result["action"])

    def test_does_not_revert_over_someone_elses_change(self):
        service = socket.create_server(("127.0.0.1", 0))
        port = service.getsockname()[1]

        def apply(live):
            service.close()
            self.fw.save()

        self.fw.on_apply = apply
        result = self.guard(checks=[f"127.0.0.1:{port}"])
        self.assertEqual(result["outcome"], "rollback_failed")
        self.assertEqual(len(self.fw.rules), 1)

    def test_dead_check_sends_nothing(self):
        with socket.create_server(("127.0.0.1", 0)) as s:
            port = s.getsockname()[1]
        with self.assertRaisesRegex(opn.ApiError, "Nothing was sent"):
            self.guard(checks=[f"127.0.0.1:{port}"])
        self.assertEqual(self.fw.calls, [])

    def test_only_accepts_writes(self):
        for path in ("firewall/filter/search_rule", "firewall/filter/apply"):
            with self.assertRaises(opn.ApiError):
                opn.guarded_change(path)


class Mcp(FirewallCase):
    def test_readonly_blocks_writes_on_any_method(self):
        os.environ["OPNSENSE_MCP_READONLY"] = "1"
        self.assertTrue(self.tool("opnsense_post", path="firewall/filter/apply")[0])
        self.assertTrue(self.tool("opnsense_guarded_change", path="firewall/filter/add_rule")[0])
        self.assertTrue(self.tool("opnsense_get", path="ftpproxy/service/stop", args=["x"])[0])
        self.assertTrue(self.tool("opnsense_post", path="firewall/filter/nope")[0])
        self.assertTrue(self.tool("opnsense_post", path="diagnostics/log/core/system/clear")[0])
        self.assertEqual(self.fw.calls, [])
        self.assertFalse(self.tool("opnsense_search", path="firewall/filter/search_rule")[0])

    def test_config_is_redacted_on_its_way_to_the_model(self):
        error, text = self.tool("opnsense_get", path="core/backup/download", args=["this"])
        self.assertFalse(error)
        self.assertNotIn("hunter2", text)

    def test_audit_of_the_running_config(self):
        self.assertFalse(self.tool("opnsense_audit_config")[0])

    def test_stdio_is_utf8(self):
        env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
        self.fw.rules["u"] = {"interface": "lan", "description": "ação — ✓"}
        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "opnsense_search",
            "arguments": {"path": "firewall/filter/search_rule", "phrase": "lan"}}}
        out = subprocess.run([sys.executable, os.path.join(SCRIPTS, "mcp_server.py")], env=env,
                             input=json.dumps(msg).encode() + b"\n", stdout=subprocess.PIPE,
                             timeout=30).stdout
        self.assertIn("ação — ✓", json.loads(out.decode("utf-8"))["result"]["content"][0]["text"])

    def test_selftest(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(mcp_server.selftest(), 0)


class Backup(FirewallCase):
    def test_backup_is_verbatim(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "c.xml")
            self.assertEqual(self.cli("backup", "--out", path)[0], 0)
            with open(path, "rb") as fh:
                data = fh.read()
        self.assertIn(b"hunter2", data)
        self.assertNotIn(b"\r", data)


class Index(unittest.TestCase):
    def test_shape(self):
        data = opn.load_index()
        self.assertEqual(data["count"], len(data["endpoints"]))
        self.assertGreater(data["count"], 2000)
        keys = {(r["mod"], r["ctl"], r["cmd"]) for r in data["endpoints"]}
        self.assertEqual(len(keys), data["count"])

    def test_verbs_and_inheritance(self):
        for path, verb in (("firewall/filter/apply", "POST"), ("wireguard/client/add_client", "POST"),
                           ("firewall/filter/toggle_rule_log", "POST"),
                           ("core/backup/revert_backup", "POST"), ("firewall/filter/get_rule", "GET")):
            self.assertEqual(opn.index_lookup(path)["m"], verb, path)

    def test_dynamic_log_controller(self):
        for path in ("diagnostics/log/core", "diagnostics/log/suricata"):
            self.assertTrue(opn.index_lookup(path)["dynamic"])

    def test_concepts_point_at_real_controllers(self):
        real = {f"{r['mod']}/{r['ctl']}" for r in opn.load_index()["endpoints"]}
        for phrase, controllers in opn.CONCEPTS.items():
            self.assertFalse(set(controllers) - real, phrase)

    def test_documented_endpoints_exist(self):
        call = re.compile(r"opnsense\.py\s+(get|post|search|guard)\s+([a-z0-9_]+/\w+/\w+)")
        bad = []
        for base, dirs, files in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d != ".git"]
            for name in files:
                if not name.endswith((".md", ".mdc")):
                    continue
                with open(os.path.join(base, name), encoding="utf-8") as fh:
                    for verb, path in call.findall(fh.read()):
                        row = opn.index_lookup(path)
                        want = "GET" if verb == "get" else "POST"
                        if path != "firewall/dnat/searchRule" and (
                                row is None or want not in row["m"].split(",")):
                            bad.append(f"{name}: {verb} {path}")
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
