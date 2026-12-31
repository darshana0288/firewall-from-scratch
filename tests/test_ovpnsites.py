import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fwcore import addresses, openvpn, ovpnsites
from fwcore.compiler import compile_config
from fwcore.model import ConfigError, parse
from fwcore.ovpnsites import ProfileError, read_profile
from tests.test_model import LAB, lab

KEY, CERT, _ = openvpn.certificate("branch", False)
TEXT = f"""# made by pfSense
dev tun
persist-tun
data-ciphers AES-256-GCM:AES-128-GCM
auth SHA256
tls-client
client
resolv-retry infinite
remote 203.0.113.7 1195 udp4
verify-x509-name "CN=Head office" subject
up /tmp/evil.sh
route 0.0.0.0 0.0.0.0
<ca>
Certificate:
    Version: 3 (0x2)
{CERT}</ca>
<cert>
{CERT}</cert>
<key>
{KEY}</key>
key-direction 1
"""
GOOD = TEXT.replace("up /tmp/evil.sh\n", "")
SITE = {"name": "branch", "networks": ["192.168.70.0/24"], "ours": ["lan0"], "profile": "s" + "ab" * 12}


class ProfileTest(unittest.TestCase):
    def refused(self, text, why, *login):
        with self.assertRaisesRegex(ProfileError, why):
            read_profile(text, *login)

    def test_what_is_kept(self):
        kept = read_profile(GOOD)
        self.assertEqual(kept["remotes"], [["203.0.113.7", 1195, "udp"]])
        self.assertEqual(sorted(kept["files"]), ["ca", "cert", "key"])
        self.assertTrue(kept["files"]["ca"].startswith("-----BEGIN CERTIFICATE-----"))
        text = ovpnsites.settings("ovs-1", kept, Path("/run/x"))
        for line in ("remote 203.0.113.7 1195 udp4", 'verify-x509-name "CN=Head office" subject', "auth SHA256", "ca /run/x/ca", "route-noexec", "script-security 0", "key-direction 1"):
            self.assertIn(line + "\n", text)
        for gone in ("route 0", "auth-user-pass", "remote-cert-tls"):  # the name of the server is checked already
            self.assertNotIn(gone, text)

    def test_programs_and_unknown_things_are_refused(self):
        self.refused(TEXT, "does not know the option “up”")
        for line in ("plugin /x.so", "tls-verify /bin/sh", "config /etc/shadow", "cd /", "iproute /x", "askpass /x"):
            self.refused(line + "\n" + GOOD, "does not know the option")
        self.refused(GOOD + "auth SHA256;up\n", "cannot be read")
        self.refused(GOOD + "<askpass>\nx\n</askpass>\n", "does not know the part")

    def test_what_is_missing(self):
        for text, why in (("", "choose the file"), ("dev tap\n" + GOOD, "tap"), (GOOD.replace("remote 203", "#"), "no server"), (GOOD.replace("<ca>", "<extra-certs>").replace("</ca>", "</extra-certs>"), r"\(ca\)"), ("ca ca.crt\n" + GOOD, "inline"),
                          ("secret static.key\n" + GOOD, "shared key"), ("comp-lzo adaptive\n" + GOOD, "compresses"), (GOOD.replace("PRIVATE", "ENCRYPTED PRIVATE"), "locked"), (GOOD.replace("</key>", ""), "end of the part"), ("remote ::1 1194\n" + GOOD, "address of the server"),
                          ("remote vpn 1194 udp6\n" + GOOD, "IPv6"), ("#" + "x" * 200000, "too long")):
            self.refused(text, why)

    def test_login(self):
        self.refused("auth-user-pass\n" + GOOD, "user name and a password")
        self.refused(GOOD, "user name and a password", "me")
        self.refused(GOOD, "user name and a password", "me", "a\nb")
        kept = read_profile("auth-user-pass\n" + GOOD, "me", "word")
        self.assertEqual(kept["login"], ["me", "word"])
        self.assertIn("auth-user-pass /run/x/login\n", ovpnsites.settings("ovs-1", kept, Path("/run/x")))

    def test_the_state(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(ovpnsites, "SECRETS", Path(folder)):
            Path(folder, SITE["profile"]).write_text(json.dumps(read_profile(GOOD)))
            tunnel = ovpnsites.Tunnel({"name": "branch", "interface": "ovs-1", "profile": SITE["profile"]}, Path(folder))
            self.assertEqual(Path(folder, "ovs-1", "key").stat().st_mode & 0o777, 0o600)
            tunnel.read("VERIFY ERROR: depth=0", 5)
            self.assertIn("not the one in the file", tunnel.state["problem"])
            tunnel.read("Initialization Sequence Completed", 7)
            self.assertEqual((tunnel.state["connected"], tunnel.state["since"], tunnel.state["problem"]), (True, 7, None))
            tunnel.read("SIGUSR1[soft,ping-restart] received, process restarting", 9)
            self.assertFalse(tunnel.state["connected"])


class SettingsTest(unittest.TestCase):
    def config(self, *sites, **more):
        return parse(lab(interface_addresses={"lan0": {"mode": "static", "address": "10.1.0.1/24"}}, openvpn_sites=list(sites), **more))

    def test_ways_and_rules(self):
        config = self.config(SITE)
        self.assertEqual(config.interfaces["ovs-abababab"], "VPN")
        files = addresses.render(config)
        self.assertIn("Kind=tun", files["05-fwcore-ovs-abababab.netdev"])
        self.assertIn("Destination=192.168.70.0/24", files["05-fwcore-ovs-abababab.network"])
        rules = compile_config(config)
        self.assertIn('iifname "ovs-abababab" ip saddr { 192.168.70.0/24 } oifname { "lan0" }', rules)
        self.assertIn('iifname { "lan0" } oifname "ovs-abababab" ip daddr { 192.168.70.0/24 }', rules)
        only = compile_config(self.config({**SITE, "start": "here"}))
        self.assertNotIn('iifname "ovs-abababab" ip saddr', only)
        self.assertEqual(self.config({**SITE, "enabled": False}).openvpn_sites, ())
        self.assertEqual(ovpnsites.render(self.config()), {})

    def test_refusals(self):
        for change, why in (({"networks": ["10.1.0.0/16"]}, "overlaps"), ({"ours": []}, "at least one"), ({"ours": ["wan0"]}, "wan0"), ({"profile": "../x"}, "again"), ({"profile": None}, "add the file"), ({"networks": []}, "at least one network")):
            with self.subTest(change), self.assertRaisesRegex(ConfigError, why):
                self.config({**SITE, **change})
        with self.assertRaisesRegex(ConfigError, "same file"):
            self.config(SITE, {**SITE, "name": "other", "networks": ["192.168.71.0/24"]})


if __name__ == "__main__":
    unittest.main()
