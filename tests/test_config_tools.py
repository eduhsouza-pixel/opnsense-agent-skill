import base64
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "skills", "opnsense", "scripts"))
import config_tools as ct  # noqa: E402

PEM = base64.b64encode(b"-----BEGIN PRIVATE KEY-----\nabc\n").decode()


def rule(uuid="r", **fields):
    base = {"enabled": 1, "sequence": 1, "action": "pass", "quick": 1, "interface": "wan",
            "direction": "in", "ipprotocol": "inet", "protocol": "any", "source_net": "any",
            "destination_net": "any", "description": "d"}
    base.update(fields)
    return f'<rule uuid="{uuid}">' + "".join(f"<{k}>{v}</{k}>" for k, v in base.items()) + "</rule>"


def config(rules="", system="", nat="", aliases="", extra=""):
    return f"""<?xml version="1.0"?><opnsense><system><webgui><protocol>https</protocol></webgui>
    {system}</system><interfaces><wan><enable>1</enable><ipaddr>dhcp</ipaddr><blockpriv>1</blockpriv>
    <blockbogons>1</blockbogons></wan><lan><enable>1</enable><ipaddr>192.168.1.1</ipaddr></lan>
    </interfaces><nat>{nat}</nat>{extra}<OPNsense><Firewall><Filter><rules>{rules}</rules></Filter>
    <Alias><aliases>{aliases}</aliases></Alias></Firewall></OPNsense></opnsense>"""


def checks(xml):
    return [f["check"] for f in ct.audit(xml)]


class Audit(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(ct.audit(config(rule(interface="lan", source_net="lan"))), [])

    def test_any_any(self):
        self.assertEqual(checks(config(rule())), ["FW001"])
        self.assertEqual(checks(config(rule(action="block"))), [])
        self.assertEqual(checks(config(rule(source_net="office"))), [])
        self.assertEqual(checks(config(rule(enabled=0))), ["FW004"])

    def test_management_exposed(self):
        web = dict(protocol="TCP", destination_net="wanip")
        self.assertEqual(checks(config(rule(destination_port="443", **web))), ["FW002"])
        self.assertEqual(checks(config(rule(destination_port="https", **web))), ["FW002"])
        self.assertEqual(checks(config(rule(destination_port="400-500", **web))), ["FW002"])
        self.assertEqual(checks(config(rule(destination_port="51820", **web))), [])
        self.assertEqual(checks(config(rule(destination_port="8443", **web),
                                       system="<webgui/>")), [])

    def test_management_through_alias(self):
        alias = '<alias uuid="a"><name>mgmt</name><type>port</type><content>22\n443</content></alias>'
        found = checks(config(rule(protocol="TCP", destination_net="(self)",
                                   destination_port="mgmt"), aliases=alias))
        self.assertEqual(found, ["FW002"])

    def test_legacy_rule(self):
        legacy = ("<filter><rule><type>pass</type><interface>wan</interface><source><any>1</any>"
                  "</source><destination><any>1</any></destination><descr>x</descr></rule></filter>")
        self.assertEqual(checks(config(extra=legacy)), ["FW001"])

    def test_port_forward(self):
        def nat(src, port, more=""):
            return (f"<rule><interface>wan</interface><source>{src}</source><destination>"
                    f"<network>wanip</network><port>{port}</port></destination><target>10.0.0.5"
                    f"</target><local-port>{port}</local-port><descr>x</descr>{more}</rule>")
        self.assertEqual(checks(config(nat=nat("<any>1</any>", 3389))), ["NAT001"])
        self.assertEqual(checks(config(nat=nat("<any>1</any>", 443))), [])
        self.assertEqual(checks(config(nat=nat("<network>office</network>", 3389))), [])
        self.assertEqual(checks(config(nat=nat("<any>1</any>", 3389, "<disabled>1</disabled>"))), [])

    def test_shadowed_rule(self):
        block = rule("a", sequence=1, interface="lan", action="block")
        later = rule("b", sequence=2, interface="lan", source_net="lan")
        self.assertEqual(checks(config(later + block)), ["FW005"])
        self.assertEqual(checks(config(later + rule("a", sequence=3, interface="lan"))), [])
        v6 = rule("b", sequence=2, interface="lan", source_net="lan", ipprotocol="inet6")
        self.assertEqual(checks(config(v6 + block)), [])

    def test_unused_alias(self):
        alias = '<alias uuid="a"><name>srv</name><type>host</type><content>10.0.0.1</content></alias>'
        self.assertEqual(checks(config(aliases=alias)), ["AL001"])
        self.assertEqual(checks(config(rule(interface="lan", source_net="srv"), aliases=alias)), [])

    def test_system(self):
        root = f"<user><name>root</name><password>{ct.DEFAULT_ROOT_HASH}</password></user>"
        ssh = "<ssh><enabled>enabled</enabled><passwordauth>1</passwordauth></ssh><disablefilter/>"
        self.assertEqual(checks(config(system=root + ssh)), ["SYS002", "SYS006", "SYS004", "SYS005"])


class Redact(unittest.TestCase):
    def test_secrets_go_and_the_rest_stays(self):
        xml = config(system=f"""<hostname>fw</hostname><user><password>pw1</password><apikeys><item>
            <key>ak1</key><secret>as1</secret></item></apikeys></user><ca><prv>{PEM}</prv></ca>
            <x><passphrase>pp1</passphrase><psk>k1</psk><odd>$6$salt$hash</odd><otp_seed>o1</otp_seed>
            </x>""")
        out, count = ct.redact(xml)
        for secret in ("pw1", "ak1", "as1", PEM, "pp1", "k1", "$6$", "o1"):
            self.assertNotIn(f">{secret}", out)
        self.assertEqual(count, 8)
        self.assertIn("<hostname>fw</hostname>", out)
        self.assertEqual(ct.redact(out)[1], 0)

    def test_rejects_other_xml(self):
        for text in ("nope", "<html/>"):
            with self.assertRaises(ct.ConfigError):
                ct.redact(text)


class Diff(unittest.TestCase):
    def test_insertion_does_not_shift_other_rules(self):
        old = config(rule("a") + rule("b", description="keep"))
        new = config(rule("new") + rule("a") + rule("b", description="changed"))
        rows = ct.diff(old, new)
        self.assertEqual([r["path"] for r in rows if r["change"] == "changed"],
                         ["/OPNsense/Firewall/Filter/rules/rule[b]/description"])
        self.assertTrue(all("[new]" in r["path"] for r in rows if r["change"] == "added"))

    def test_changed_secret_is_reported_but_hidden(self):
        rows = ct.diff(config(system="<password>aaa</password>"),
                       config(system="<password>bbb</password>"))
        self.assertEqual(len(rows), 1)
        self.assertNotIn("bbb", ct.format_diff(rows))

    def test_identical(self):
        self.assertEqual(ct.format_diff(ct.diff(config(), config())), "no differences")


if __name__ == "__main__":
    unittest.main()
