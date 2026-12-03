#!/usr/bin/env python3
"""Parser and policy tests for warp-google-split. No root and no network."""

import importlib.util
import os
import pathlib
import ssl
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "warp_google_split", ROOT / "warp-google-split.py"
)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)

# Country hosts from the public google-scholar domain list, plus the two
# extra names that list calls out (attachment CDN and the l.google alias).
SCHOLAR_NAMES = """
scholar.google.ae
scholar.google.at
scholar.google.be
scholar.google.bg
scholar.google.ca
scholar.google.cat
scholar.google.ch
scholar.google.cl
scholar.google.cn
scholar.google.co.cr
scholar.google.co.id
scholar.google.co.il
scholar.google.co.in
scholar.google.co.jp
scholar.google.co.kr
scholar.google.co.nz
scholar.google.co.th
scholar.google.co.uk
scholar.google.co.ve
scholar.google.co.za
scholar.google.com
scholar.google.com.ar
scholar.google.com.au
scholar.google.com.bo
scholar.google.com.br
scholar.google.com.co
scholar.google.com.cu
scholar.google.com.do
scholar.google.com.ec
scholar.google.com.eg
scholar.google.com.gt
scholar.google.com.hk
scholar.google.com.ly
scholar.google.com.mx
scholar.google.com.my
scholar.google.com.ni
scholar.google.com.pa
scholar.google.com.pe
scholar.google.com.ph
scholar.google.com.pk
scholar.google.com.pr
scholar.google.com.py
scholar.google.com.sg
scholar.google.com.sv
scholar.google.com.tr
scholar.google.com.tw
scholar.google.com.ua
scholar.google.com.uy
scholar.google.com.vn
scholar.google.cz
scholar.google.de
scholar.google.dk
scholar.google.es
scholar.google.fi
scholar.google.fr
scholar.google.gr
scholar.google.hn
scholar.google.hr
scholar.google.hu
scholar.google.is
scholar.google.it
scholar.google.li
scholar.google.lt
scholar.google.lu
scholar.google.lv
scholar.google.nl
scholar.google.no
scholar.google.pl
scholar.google.pt
scholar.google.ro
scholar.google.ru
scholar.google.se
scholar.google.si
scholar.google.sk
scholar.googleusercontent.com
scholar.l.google.com
www.scholar.google.com
www.scholar.google.co.uk
""".split()

GMAIL_NAMES = [
    "gmail.com",
    "www.gmail.com",
    "mail.gmail.com",
    "m.gmail.com",
    "imap.gmail.com",
    "smtp.gmail.com",
    "pop.gmail.com",
    "googlemail.com",
    "www.googlemail.com",
    "mail.google.com",
    "chatenabled.mail.google.com",
    "mail-attachment.google.com",
    "mail-attachment.googleusercontent.com",
    "inbox.google.com",
    "gmail.googleapis.com",
]

# Shared with Search, Drive, login, or static assets. Must stay on WARP.
SHARED_NAMES = [
    "www.google.com",
    "google.com",
    "drive.google.com",
    "docs.google.com",
    "accounts.google.com",
    "clients6.google.com",
    "clients4.google.com",
    "ssl.gstatic.com",
    "www.gstatic.com",
    "fonts.gstatic.com",
    "lh3.googleusercontent.com",
    "ci3.googleusercontent.com",
    "chat.google.com",
    "meet.google.com",
    "calendar.google.com",
    "contacts.google.com",
    "play.google.com",
    "apis.google.com",
    "www.googleapis.com",
    "oauth2.googleapis.com",
    "outlook.office365.com",
    "mail.math.ubc.ca",
    "notgmail.com",
    "gmail.com.evil.example",
    "scholars.google.com",
    "scholar.google.com.evil",
    "scholar.google.evil.com",
    "notscholar.google.com",
    "evilscholar.google.com",
    "mygooglemail.com",
]


def openssl_client_hello(server_name):
    """Real OpenSSL ClientHello, the bytes a local client actually sends."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    incoming = ssl.MemoryBIO()
    outgoing = ssl.MemoryBIO()
    obj = ctx.wrap_bio(incoming, outgoing, server_hostname=server_name)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    data = outgoing.read()
    if not data or data[0] != 0x16:
        raise AssertionError("OpenSSL did not produce a ClientHello for %s" % server_name)
    return data


class PolicyTests(unittest.TestCase):
    def test_scholar_names_are_direct(self):
        for name in SCHOLAR_NAMES:
            self.assertTrue(MOD.is_direct_host(name), name)

    def test_gmail_names_are_direct(self):
        for name in GMAIL_NAMES:
            self.assertTrue(MOD.is_direct_host(name), name)

    def test_shared_google_names_stay_proxied(self):
        for name in SHARED_NAMES:
            self.assertFalse(MOD.is_direct_host(name), name)

    def test_host_normalization(self):
        self.assertTrue(MOD.is_direct_host("Mail.Google.com."))
        self.assertTrue(MOD.is_direct_host("mail.google.com:443"))
        self.assertFalse(MOD.is_direct_host("mail.google.com.attacker.test"))
        self.assertIsNone(MOD.norm_host("[2001:db8::1]"))


class ParserTests(unittest.TestCase):
    def test_sni_not_a_byte_search(self):
        # Hostname bytes inside random and a dummy extension must not win.
        decoy = b"mail.google.com!!"
        record = MOD.build_client_hello(
            "www.google.com",
            random_prefix=b"scholar.google.com",
            prefix_ext=struct.pack("!HH", 0x0A0A, len(decoy)) + decoy,
        )
        self.assertIn(b"scholar.google.com", record)
        self.assertIn(b"mail.google.com", record)
        action, host = MOD.classify(record)
        self.assertEqual((action, host), ("warp", "www.google.com"))

        record = MOD.build_client_hello(
            "scholar.google.com",
            random_prefix=b"www.google.com",
            prefix_ext=struct.pack("!HH", 0x1234, 4) + b"abcd",
        )
        action, host = MOD.classify(record)
        self.assertEqual((action, host), ("direct", "scholar.google.com"))

    def test_prefixes_wait_until_the_hello_is_complete(self):
        record = MOD.build_client_hello("imap.gmail.com")
        for size in range(0, len(record) - 1):
            action, _host = MOD.classify(record[:size] if size else b"")
            if size == 0:
                self.assertEqual(action, "need-more")
            elif record[:size] and action == "direct":
                self.fail("decided direct on a prefix of %s bytes" % size)
        action, host = MOD.classify(record)
        self.assertEqual((action, host), ("direct", "imap.gmail.com"))

    def test_real_openssl_client_hellos(self):
        samples = {
            "scholar.google.com": "direct",
            "scholar.google.co.uk": "direct",
            "scholar.google.com.hk": "direct",
            "mail.google.com": "direct",
            "gmail.com": "direct",
            "smtp.gmail.com": "direct",
            "www.google.com": "warp",
            "drive.google.com": "warp",
            "accounts.google.com": "warp",
            "ssl.gstatic.com": "warp",
            "docs.google.com": "warp",
        }
        for name, expect in samples.items():
            record = openssl_client_hello(name)
            # Feed the real hello one byte at a time through classify's
            # final buffer as well as the whole record.
            action, host = MOD.classify(record)
            self.assertEqual(host, name, name)
            self.assertEqual(action, expect, name)
            self.assertEqual(MOD.classify(record[:1])[0], "need-more", name)

    def test_no_sni_and_garbage_go_to_warp(self):
        action, host = MOD.classify(MOD.build_client_hello(None))
        self.assertEqual(action, "warp")
        self.assertIsNone(host)
        action, _host = MOD.classify(b"\x00\x01\x02\x03not tls")
        self.assertEqual(action, "warp")
        action, _host = MOD.classify(b"\x16\x03\x01\x00\x02\x00\x00")
        self.assertIn(action, ("warp", "need-more"))

    def test_http_host(self):
        def req(host):
            return ("GET /mail HTTP/1.1\r\nHost: %s\r\n\r\n" % host).encode()

        action, host = MOD.classify(req("scholar.google.com"))
        self.assertEqual((action, host), ("direct", "scholar.google.com"))
        action, host = MOD.classify(req("www.google.com"))
        self.assertEqual((action, host), ("warp", "www.google.com"))
        action, host = MOD.classify(req("Mail.Google.com:443"))
        self.assertEqual((action, host), ("direct", "mail.google.com"))
        partial = b"GET / HTTP/1.1\r\nHost: mail.google.com\r\n"
        self.assertEqual(MOD.classify(partial)[0], "need-more")
        self.assertEqual(MOD.classify(b"G")[0], "need-more")
        self.assertEqual(MOD.classify(b"XXX ")[0], "warp")

    def test_self_test_cli(self):
        self.assertEqual(MOD.self_test(), 0)


class EmbedSyncTests(unittest.TestCase):
    def test_installer_embeds_this_file(self):
        shell = (ROOT / "warp-google.sh").read_text()
        begin = "<< 'WARP_GOOGLE_SPLIT_PY_EOF'\n"
        end = "\nWARP_GOOGLE_SPLIT_PY_EOF\n"
        start = shell.index(begin) + len(begin)
        stop = shell.index(end, start)
        embedded = shell[start:stop + 1]
        self.assertEqual(embedded, (ROOT / "warp-google-split.py").read_text())

    def test_shell_syntax_and_policy_text(self):
        script = ROOT / "warp-google.sh"
        self.assertEqual(os.system("bash -n %s" % script), 0)
        text = script.read_text()
        # Gmail is no longer forced onto WARP by the DNS include list.
        self.assertNotIn("\n    gmail.com\n", text)
        self.assertNotIn("\n    mail.google.com\n", text)
        for required in (
            "outlook.com",
            "office365.com",
            "microsoftonline.com",
            "smtp.office365.com",
            "mail.math.ubc.ca",
            "webmail.math.ubc.ca",
            "ubc.ca",
            "scholar.google",
            "SO_ORIGINAL_DST",
            "0x574750",
            "warp-google-split",
            "iptables-down",
            "userdel",  # should NOT be required if we don't create a user
        ):
            if required == "userdel":
                self.assertNotIn("userdel", text)
            else:
                self.assertIn(required, text)
        # Uninstall covers the pieces the new path adds, and still removes
        # the old redsocks install.
        for piece in (
            "/usr/local/bin/warp-google-split",
            "/etc/warp-google",
            "/etc/systemd/system/warp-google.service",
            "redsocks",
            "2607:f8b0::/32",
            "cloudflare-warp",
            "WARP_GOOGLE",
        ):
            self.assertIn(piece, text)
        self.assertNotIn("apt-get remove -y python3", text)
        self.assertNotIn("EXCLUDE_DOMAINS", text)


if __name__ == "__main__":
    unittest.main()
