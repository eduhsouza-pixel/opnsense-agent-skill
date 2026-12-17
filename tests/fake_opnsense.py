"""A small OPNsense stand-in reproducing behaviour confirmed in its PHP source:
failures over HTTP 200, POST-only grid parameters, revisions[0] being the
running configuration, and revert_backup not reloading any service."""
import base64
import copy
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY, SECRET = "k", "s"


class FakeOPNsense:
    def __init__(self):
        self.rules, self.live = {}, {}
        self.history = [("config-1.xml", {})]
        self.calls = []
        self.break_commit = self.break_revert = self.redirect = False
        self.outages = 0  # requests to answer with a 503
        self.on_apply = lambda live: None
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, payload, code=200):
                data = payload.encode() if isinstance(payload, str) else json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def handle_any(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if fake.redirect:
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:1/steal")
                    self.end_headers()
                    return
                token = base64.b64encode(f"{KEY}:{SECRET}".encode()).decode()
                if self.headers.get("Authorization") != "Basic " + token:
                    return self.reply({"status": 401}, 401)
                if fake.outages:
                    fake.outages -= 1
                    return self.reply({"status": 503}, 503)
                fake.calls.append((self.command, self.path))
                self.reply(fake.route(self.command, self.path, json.loads(body or b"{}")))

            do_GET = do_POST = handle_any

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def save(self):
        self.history.insert(0, (f"config-{len(self.history) + 1}.xml", copy.deepcopy(self.rules)))

    def route(self, method, path, body):
        parts = path.split("/")[2:]
        name, args = "/".join(parts[:3]), parts[3:]
        post = method == "POST"
        if name == "firewall/filter/add_rule":
            if not post or not body.get("rule", {}).get("interface"):
                return {"result": "failed", "validations": {"rule.interface": "required"}}
            uuid = f"uuid-{len(self.rules) + 1}"
            self.rules[uuid] = body["rule"]
            self.save()
            return {"result": "saved", "uuid": uuid}
        if name == "firewall/filter/search_rule":
            phrase = body.get("searchPhrase", "") if post else ""
            rows = [{"uuid": u, **r} for u, r in self.rules.items() if phrase in json.dumps(r)]
            return {"total": len(rows), "rowCount": len(rows), "current": 1, "rows": rows}
        if name == "firewall/filter/apply":
            if self.break_commit:
                return {"status": "Error (1)"}
            self.live = copy.deepcopy(self.rules)
            self.on_apply(self.live)
            return {"status": "OK\n\n"}
        if name == "core/backup/backups":
            return {"items": [{"id": i} for i, _ in self.history]}
        if name == "core/backup/revert_backup":
            found = dict(self.history).get(args[0])
            if found is None or self.break_revert:
                return {"status": "not_found"}
            self.rules = copy.deepcopy(found)
            self.save()
            return {"status": "reverted"}
        if name == "core/backup/download":
            return ('<?xml version="1.0"?>\n<opnsense><system><user><name>root</name>'
                    '<password>hunter2</password></user></system></opnsense>')
        return {"status": "ok"}
