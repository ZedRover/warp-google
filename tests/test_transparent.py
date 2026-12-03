#!/usr/bin/env python3
"""Netns test: same Google IP, SNI decides direct vs WARP.

Needs root, iptables and iproute2. Does not install Cloudflare WARP and does
not touch the host network namespace's iptables.
"""

import importlib.util
import os
import pathlib
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import textwrap
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
NS = "wg-sni-%s" % os.getpid()
GOOGLE_IP = "142.250.1.1"
MARK = "0x574750"
HELPER = pathlib.Path("/usr/local/bin/warp-google")
SPLIT = pathlib.Path("/usr/local/bin/warp-google-split")
ENV_DIR = pathlib.Path("/etc/warp-google")
ENV_FILE = ENV_DIR / "split.env"

DIRECT_NAMES = [
    "scholar.google.com",
    "scholar.google.co.uk",
    "scholar.google.com.hk",
    "www.scholar.google.com",
    "scholar.l.google.com",
    "scholar.googleusercontent.com",
    "gmail.com",
    "mail.google.com",
    "imap.gmail.com",
    "smtp.gmail.com",
    "googlemail.com",
    "mail-attachment.google.com",
    "gmail.googleapis.com",
]
WARP_NAMES = [
    "www.google.com",
    "google.com",
    "drive.google.com",
    "docs.google.com",
    "accounts.google.com",
    "clients6.google.com",
    "ssl.gstatic.com",
    "lh3.googleusercontent.com",
    "scholars.google.com",
    "chat.google.com",
    "calendar.google.com",
]


def openssl_hello(name):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(incoming, outgoing, server_hostname=name)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def recvn(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("short read")
        buf += chunk
    return buf


def run(cmd, check=True, env=None):
    return subprocess.run(cmd, check=check, text=True, capture_output=True, env=env)


def host_chain_exists():
    proc = subprocess.run(
        ["iptables", "-t", "nat", "-S", "WARP_GOOGLE"],
        capture_output=True, text=True,
    )
    return proc.returncode == 0


def extract_helper():
    shell = (ROOT / "warp-google.sh").read_text()
    begin = "<< 'WARP_GOOGLE_HELPER_EOF'\n"
    end = "\nWARP_GOOGLE_HELPER_EOF\n"
    start = shell.index(begin) + len(begin)
    stop = shell.index(end, start)
    return shell[start:stop + 1]


def install_files():
    saved = {}
    for path in (HELPER, SPLIT, ENV_FILE):
        if path.exists():
            saved[str(path)] = path.read_bytes()
    HELPER.write_text(extract_helper())
    HELPER.chmod(0o755)
    shutil.copy(str(ROOT / "warp-google-split.py"), str(SPLIT))
    SPLIT.chmod(0o755)
    ENV_DIR.mkdir(parents=True, exist_ok=True)
    ENV_FILE.write_text(
        "WARP_PROXY_PORT=40010\nWARP_SPLIT_PORT=12345\nWARP_SPLIT_MARK=%s\n" % MARK
    )
    return saved


def restore_files(saved):
    for path in (HELPER, SPLIT, ENV_FILE):
        key = str(path)
        if key in saved:
            path.write_bytes(saved[key])
        elif path.exists():
            path.unlink()
    if ENV_DIR.exists() and not any(ENV_DIR.iterdir()):
        ENV_DIR.rmdir()


def ns_exec(args, env_extra=None, check=True):
    cmd = ["ip", "netns", "exec", NS] + args
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(cmd, check=check, text=True, capture_output=True, env=env)


def assert_rules():
    listed = ns_exec(["iptables", "-t", "nat", "-S"]).stdout
    if "WARP_GOOGLE" not in listed:
        raise SystemExit("WARP_GOOGLE chain missing:\n" + listed)
    chain = "\n".join(line for line in listed.splitlines() if "WARP_GOOGLE" in line)
    if "574750" not in chain:
        raise SystemExit("bypass mark missing:\n" + chain)
    if "-j RETURN" not in chain:
        raise SystemExit("no RETURN bypass:\n" + chain)
    if "203.0.113.10" not in chain:
        raise SystemExit("outlook/ubc address was not appended:\n" + chain)
    if "REDIRECT" not in chain or "12345" not in chain:
        raise SystemExit("redirect missing:\n" + chain)
    if "142.250.0.0/15" not in chain:
        raise SystemExit("google cidr missing:\n" + chain)
    # The only RETURNs are the mark bypass and loopback, not a resolved IP.
    for line in chain.splitlines():
        if line.endswith("-j RETURN") or " -j RETURN" in line:
            if "mark" in line or "127.0.0.0/8" in line:
                continue
            raise SystemExit("unexpected RETURN (IP exclusion is not allowed):\n" + line)
    jumps = [
        line for line in listed.splitlines()
        if line.startswith("-A OUTPUT") and "WARP_GOOGLE" in line
    ]
    if len(jumps) != 1:
        raise SystemExit("OUTPUT jump count %s:\n%s" % (len(jumps), listed))
    log = pathlib.Path("/tmp/warp-google-getent.log").read_text()
    for domain in (
        "outlook.com",
        "office365.com",
        "microsoftonline.com",
        "smtp.office365.com",
        "mail.math.ubc.ca",
        "webmail.math.ubc.ca",
        "ubc.ca",
    ):
        if domain not in log:
            raise SystemExit("did not resolve %s\n%s" % (domain, log))
    for forbidden in ("gmail.com", "mail.google.com", "scholar.google.com"):
        if forbidden in log:
            raise SystemExit("resolved %s; that include list must be gone\n%s" % (forbidden, log))


def inside():
    """Run inside the netns. Exit non-zero on failure."""
    spec = importlib.util.spec_from_file_location(
        "warp_google_split", str(ROOT / "warp-google-split.py")
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    stop = threading.Event()
    socks_hits = []
    direct_hits = []
    lock = threading.Lock()

    def serve(bind, label, hits):
        lsock = socket.socket()
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsock.bind(bind)
        lsock.listen(64)
        lsock.settimeout(0.5)

        def loop():
            while not stop.is_set():
                try:
                    conn, _addr = lsock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(
                    target=client_thread, args=(conn, label, hits), daemon=True
                ).start()
            lsock.close()

        threading.Thread(target=loop, daemon=True).start()
        return lsock

    def client_thread(conn, label, hits):
        try:
            conn.settimeout(1.0)
            if label == "socks":
                head = recvn(conn, 2)
                methods = recvn(conn, head[1])
                if 0 not in methods:
                    conn.sendall(b"\x05\xff")
                    return
                conn.sendall(b"\x05\x00")
                req = recvn(conn, 4)
                if req[3] != 1:
                    raise AssertionError("expected IPv4 SOCKS connect")
                ip = socket.inet_ntoa(recvn(conn, 4))
                port = struct.unpack("!H", recvn(conn, 2))[0]
                conn.sendall(
                    b"\x05\x00\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00"
                )
                try:
                    payload = conn.recv(8192)
                except socket.timeout:
                    payload = b""
                with lock:
                    hits.append((ip, port, payload[:80]))
                conn.sendall(b"VIA-WARP")
            else:
                try:
                    payload = conn.recv(8192)
                except socket.timeout:
                    payload = b""
                with lock:
                    hits.append(payload[:80])
                conn.sendall(b"VIA-DIRECT")
        finally:
            try:
                conn.close()
            except OSError:
                pass

    serve((GOOGLE_IP, 443), "direct", direct_hits)
    serve((GOOGLE_IP, 80), "direct", direct_hits)
    serve(("127.0.0.1", 40010), "socks", socks_hits)

    log_path = "/tmp/warp-google-split-test.log"
    logf = open(log_path, "w")
    env = os.environ.copy()
    env["WARP_SPLIT_FIRST_BYTE_TIMEOUT"] = "0.35"
    env["WARP_SPLIT_DEBUG"] = "1"
    proc = subprocess.Popen(
        [str(SPLIT), "--foreground"],
        stdout=logf, stderr=subprocess.STDOUT, env=env,
    )
    try:
        deadline = time.time() + 3
        while time.time() < deadline:
            try:
                probe = socket.create_connection(("127.0.0.1", 12345), timeout=0.2)
                probe.close()
                break
            except OSError:
                if proc.poll() is not None:
                    raise SystemExit("splitter exited early, see %s" % log_path)
                time.sleep(0.05)
        else:
            raise SystemExit("splitter did not listen")

        failures = []

        def probe_bytes(payload, port, expect):
            sock = socket.create_connection((GOOGLE_IP, port), timeout=2)
            sock.settimeout(2)
            sock.sendall(payload)
            data = b""
            while expect.encode() not in data and len(data) < 64:
                chunk = sock.recv(64)
                if not chunk:
                    break
                data += chunk
            sock.close()
            if data != expect.encode() and not data.startswith(expect.encode()):
                failures.append("%s port %s -> %r" % (expect, port, data))
            return data

        def check_name(name, expect, port=443, hello=None):
            before_s = len(socks_hits)
            before_d = len(direct_hits)
            payload = hello if hello is not None else openssl_hello(name)
            got = probe_bytes(payload, port, expect)
            if got.startswith(b"VIA-DIRECT"):
                if len(direct_hits) != before_d + 1:
                    failures.append("%s direct hit count" % name)
                if len(socks_hits) != before_s:
                    failures.append("%s also hit WARP" % name)
            elif got.startswith(b"VIA-WARP"):
                if len(socks_hits) != before_s + 1:
                    failures.append("%s socks hit count" % name)
                if len(direct_hits) != before_d:
                    failures.append("%s also hit direct (shared IP hole)" % name)
                ip, dport, _payload = socks_hits[-1]
                if ip != GOOGLE_IP or dport != port:
                    failures.append("%s socks dest %s:%s" % (name, ip, dport))
            else:
                failures.append("%s unexpected %r" % (name, got))

        for name in DIRECT_NAMES:
            check_name(name, "VIA-DIRECT")
        for name in WARP_NAMES:
            check_name(name, "VIA-WARP")

        # Same address, decoy hostname bytes in the random, real SNI wins.
        decoy = b"scholar.google.com"
        warp_hello = mod.build_client_hello(
            "www.google.com",
            random_prefix=decoy,
            prefix_ext=struct.pack("!HH", 0x0A0A, len(b"mail.google.com")) + b"mail.google.com",
        )
        direct_hello = mod.build_client_hello(
            "scholar.google.com",
            random_prefix=b"www.google.com",
        )
        check_name("decoy-search", "VIA-WARP", hello=warp_hello)
        check_name("decoy-scholar", "VIA-DIRECT", hello=direct_hello)

        http_direct = b"GET / HTTP/1.1\r\nHost: mail.google.com\r\n\r\n"
        http_warp = b"GET / HTTP/1.1\r\nHost: www.google.com\r\n\r\n"
        check_name("http-gmail", "VIA-DIRECT", port=80, hello=http_direct)
        check_name("http-search", "VIA-WARP", port=80, hello=http_warp)

        # ClientHello dribbled so the peek has to wait for the rest.
        hello = openssl_hello("scholar.google.de")
        sock = socket.create_connection((GOOGLE_IP, 443), timeout=2)
        sock.settimeout(2)
        sock.sendall(hello[:1])
        time.sleep(0.08)
        sock.sendall(hello[1:])
        data = sock.recv(64)
        sock.close()
        if not data.startswith(b"VIA-DIRECT"):
            failures.append("fragmented scholar -> %r" % (data,))

        # No client bytes: cannot see a name, must stay on WARP.
        before_d = len(direct_hits)
        sock = socket.create_connection((GOOGLE_IP, 443), timeout=2)
        sock.settimeout(2)
        data = sock.recv(64)
        sock.close()
        if not data.startswith(b"VIA-WARP"):
            failures.append("server-first -> %r" % (data,))
        if len(direct_hits) != before_d:
            failures.append("server-first touched the direct path")

        # Not TLS and not HTTP.
        check_name("garbage", "VIA-WARP", hello=b"\x00\x01\x02\x03\x04hello")

        if failures:
            sys.stderr.write("splitter log:\n")
            sys.stderr.write(pathlib.Path(log_path).read_text()[-4000:])
            raise SystemExit("FAIL\n" + "\n".join(failures))
        print(
            "ok direct=%s warp_probes=%s socks=%s direct_hits=%s"
            % (len(DIRECT_NAMES), len(WARP_NAMES), len(socks_hits), len(direct_hits))
        )
    finally:
        stop.set()
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
        logf.close()


def main():
    if os.geteuid() != 0:
        print("run as root", file=sys.stderr)
        return 1
    if "--inside" in sys.argv:
        inside()
        return 0
    if host_chain_exists():
        print("host already has WARP_GOOGLE; refusing to run", file=sys.stderr)
        return 1
    signal.alarm(90)
    saved = install_files()
    subprocess.run(["ip", "netns", "del", NS], stderr=subprocess.DEVNULL)
    subprocess.run(["ip", "netns", "add", NS], check=True)
    mock = pathlib.Path("/tmp/warp-google-mock-bin")
    if mock.exists():
        shutil.rmtree(mock)
    mock.mkdir()
    (mock / "getent").write_text(textwrap.dedent("""\
        #!/bin/bash
        printf '%s\\n' "$*" >> /tmp/warp-google-getent.log
        echo "203.0.113.10 STREAM $2"
        echo "203.0.113.10 DGRAM"
    """))
    (mock / "getent").chmod(0o755)
    pathlib.Path("/tmp/warp-google-getent.log").write_text("")
    try:
        subprocess.run(["ip", "netns", "exec", NS, "ip", "link", "set", "lo", "up"], check=True)
        subprocess.run(
            ["ip", "netns", "exec", NS, "ip", "addr", "add", GOOGLE_IP + "/32", "dev", "lo"],
            check=True,
        )
        path = "%s:%s" % (mock, os.environ.get("PATH", "/usr/bin"))
        up = ns_exec([str(HELPER), "iptables-up"], env_extra={"PATH": path}, check=False)
        if up.returncode != 0:
            raise SystemExit("iptables-up failed\n%s\n%s" % (up.stdout, up.stderr))
        up2 = ns_exec([str(HELPER), "iptables-up"], env_extra={"PATH": path}, check=False)
        if up2.returncode != 0:
            raise SystemExit("second iptables-up failed\n%s\n%s" % (up2.stdout, up2.stderr))
        if host_chain_exists():
            raise SystemExit("rules leaked onto the host namespace")
        assert_rules()
        proc = subprocess.run(
            ["ip", "netns", "exec", NS, sys.executable, str(pathlib.Path(__file__).resolve()), "--inside"],
            text=True, capture_output=True,
        )
        if proc.returncode != 0:
            raise SystemExit(
                "inside test failed rc=%s\n%s\n%s" % (proc.returncode, proc.stdout, proc.stderr)
            )
        down = ns_exec([str(HELPER), "iptables-down"], check=False)
        if down.returncode != 0:
            raise SystemExit("iptables-down failed\n%s" % down.stderr)
        listed = ns_exec(["iptables", "-t", "nat", "-S"]).stdout
        if "WARP_GOOGLE" in listed:
            raise SystemExit("chain survived iptables-down:\n" + listed)
        # A second down is a no-op (uninstall calls it even when already clear).
        ns_exec([str(HELPER), "iptables-down"])
        if host_chain_exists():
            raise SystemExit("host chain appeared")
        print(proc.stdout.strip())
        print("iptables-up/down roundtrip ok")
        return 0
    finally:
        subprocess.run(
            ["ip", "netns", "exec", NS, str(HELPER), "iptables-down"],
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(["ip", "netns", "del", NS], stderr=subprocess.DEVNULL)
        restore_files(saved)
        if host_chain_exists():
            subprocess.run(["iptables", "-t", "nat", "-D", "OUTPUT", "-j", "WARP_GOOGLE"], stderr=subprocess.DEVNULL)
            subprocess.run(["iptables", "-t", "nat", "-F", "WARP_GOOGLE"], stderr=subprocess.DEVNULL)
            subprocess.run(["iptables", "-t", "nat", "-X", "WARP_GOOGLE"], stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    try:
        rc = main()
    except SystemExit as exc:
        if exc.code not in (0, None):
            print(exc, file=sys.stderr)
            sys.exit(1 if exc.code is None else int(exc.code) if str(exc.code).isdigit() else 1)
        raise
    sys.exit(rc or 0)
