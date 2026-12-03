#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Local transparent splitter in front of Cloudflare WARP's SOCKS5 proxy.

Google anycast addresses are shared. scholar.google.com, mail.google.com and
www.google.com often live in the same prefixes (and sometimes on the same
address). An iptables RETURN keyed on a DNS answer would either miss the
name after the next resolver change or also send Search, Drive and the rest
direct. NAT is decided on the SYN packet, before the ClientHello exists, so
the name match has to happen in a process that accepts the redirected TCP
connection.

This program is that process. iptables REDIRECTs matching TCP (Google CIDRs
and the non-Google mail hosts the installer still appends) to 127.0.0.1:12345.
For each connection we read the original destination (SO_ORIGINAL_DST) and
peek at the first bytes:

  * TLS ClientHello  -> Server Name Indication
  * HTTP request     -> Host header
  * anything else, or a server that speaks first (SMTP submission, ...)
                     -> not enough information

Scholar and Gmail names connect straight to the original destination, so
they follow the system default route. Every other name is opened through
the local WARP SOCKS5 proxy. If the name cannot be read, the connection
goes to WARP. That is the safe direction: a parse failure must not open a
hole for the Google services that are still supposed to be proxied.

The direct socket sets SO_MARK to WARP_SPLIT_MARK (default 0x574750). The
WARP_GOOGLE nat chain RETURNs that mark before REDIRECT, which is what
stops the direct connect from being captured again. The mark is only a
bypass flag inside our chain. It is not Tailscale's mark (0x80000) and it
does not add a policy route, so it does not by itself change the default
route. No fwmark is a reliable substitute for the hostname: the same
address stays proxied when the SNI is www.google.com and goes direct when
the SNI is scholar.google.com.

Shared Google frontends stay on WARP on purpose. accounts.google.com,
www.google.com, drive.google.com, clients*.google.com, *.gstatic.com and
the general *.googleusercontent.com wildcard are used by products that
this script still proxies. Excluding them would send those products direct.
Gmail's own mailbox and attachment hosts are specific enough to exclude;
Scholar's country hosts are too.

ECH: as checked when this was written, scholar.google.com / gmail.com /
mail.google.com do not publish an HTTPS/SVCB ech key, so the ClientHello
SNI is still in the clear. If a client ever sends Encrypted Client Hello
and the outer name is not the real host, we cannot see it and the
connection stays on WARP (fail closed for the bypass).

QUIC/HTTP3 is UDP and is not redirected. That was already true of the
redsocks rules; this program does not change it.
"""

from __future__ import print_function

import os
import re
import select
import signal
import socket
import struct
import sys
import threading
import time

try:
    import syslog
except ImportError:  # pragma: no cover
    syslog = None

SO_ORIGINAL_DST = 80
MAX_PEEK = 16384

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 12345
SOCKS_HOST = "127.0.0.1"
SOCKS_PORT = 40010
# Odd mark so it does not collide with Tailscale's default 0x80000.
BYPASS_MARK = 0x574750
FIRST_BYTE_TIMEOUT = 0.4
HELLO_TIMEOUT = 3.0
DEBUG = False

# Label-boundary suffixes. "gmail.com" matches gmail.com and imap.gmail.com,
# not notgmail.com and not gmail.com.evil.example.
#
# Kept specific to Gmail. accounts.google.com, www.google.com, gstatic and
# clients*.google.com are shared with Search/Drive/login and stay on WARP.
_GMAIL_SUFFIXES = (
    "gmail.com",
    "googlemail.com",
    "mail.google.com",
    "mail-attachment.google.com",
    "inbox.google.com",
    "gmail.googleapis.com",
    "mail-attachment.googleusercontent.com",
)

# scholar.google.com, scholar.google.co.uk, scholar.google.com.hk,
# scholar.google.de, scholar.google.cat, plus a subdomain such as
# www.scholar.google.com. The tail is a small public-suffix shape so
# scholar.google.com.evil does not match.
_SCHOLAR_HOST = re.compile(
    r"^(?:[a-z0-9-]+\.)*scholar\.google\.(?:"
    r"com\.[a-z]{2}|co\.[a-z]{2}|ac\.[a-z]{2}|org\.[a-z]{2}|ne\.[a-z]{2}|"
    r"com|cat|[a-z]{2}"
    r")$"
)

_STATS_LOCK = threading.Lock()
_STATS = {"direct": 0, "warp": 0}
_LOG_LOCK = threading.Lock()
_LAST_DIRECT_LOG = {}


def log(level, msg):
    line = "warp-google-split: %s" % (msg,)
    try:
        sys.stderr.write(line + "\n")
        sys.stderr.flush()
    except Exception:
        pass
    if syslog is not None:
        try:
            syslog.syslog(level, msg)
        except Exception:
            pass


def debug(msg):
    if DEBUG:
        level = syslog.LOG_DEBUG if syslog is not None else 7
        log(level, msg)


def load_env_file(path):
    cfg = {}
    try:
        handle = open(path, "r")
    except OSError:
        return cfg
    with handle:
        for raw in handle:
            line = raw.split("#", 1)[0].strip()
            if not line or "=" not in line:
                continue
            key, value = line.split("=", 1)
            value = value.strip().strip('"').strip("'").replace("\r", "")
            cfg[key.strip()] = value
    return cfg


def _setting(file_cfg, name, default):
    env = os.environ.get(name)
    if env:
        return env
    if name in file_cfg and file_cfg[name] != "":
        return file_cfg[name]
    return default


def apply_config():
    global LISTEN_PORT, SOCKS_HOST, SOCKS_PORT, BYPASS_MARK
    global FIRST_BYTE_TIMEOUT, HELLO_TIMEOUT, DEBUG
    file_cfg = load_env_file("/etc/warp-google/split.env")
    LISTEN_PORT = int(_setting(file_cfg, "WARP_SPLIT_PORT", str(LISTEN_PORT)), 10)
    SOCKS_PORT = int(_setting(file_cfg, "WARP_PROXY_PORT", str(SOCKS_PORT)), 10)
    SOCKS_HOST = _setting(file_cfg, "WARP_PROXY_HOST", SOCKS_HOST)
    BYPASS_MARK = int(_setting(file_cfg, "WARP_SPLIT_MARK", hex(BYPASS_MARK)), 0)
    FIRST_BYTE_TIMEOUT = float(
        _setting(file_cfg, "WARP_SPLIT_FIRST_BYTE_TIMEOUT", str(FIRST_BYTE_TIMEOUT))
    )
    HELLO_TIMEOUT = float(
        _setting(file_cfg, "WARP_SPLIT_HELLO_TIMEOUT", str(HELLO_TIMEOUT))
    )
    DEBUG = _setting(file_cfg, "WARP_SPLIT_DEBUG", "0") == "1"


def norm_host(host):
    if host is None:
        return None
    if not isinstance(host, str):
        try:
            host = host.decode("ascii")
        except Exception:
            return None
    host = host.strip().lower().rstrip(".")
    if not host:
        return None
    if host.startswith("[") and "]" in host:
        return None
    # Host: mail.google.com:443
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    try:
        host.encode("ascii")
    except UnicodeEncodeError:
        try:
            host = host.encode("idna").decode("ascii")
        except Exception:
            return None
    if len(host) > 253 or not re.fullmatch(r"[a-z0-9.-]+", host):
        return None
    return host


def _suffix_match(host, suffix):
    return host == suffix or host.endswith("." + suffix)


def is_scholar_host(host):
    return _SCHOLAR_HOST.fullmatch(host) is not None


def is_direct_host(host):
    """True only for Scholar and Gmail frontends, not shared Google names."""
    host = norm_host(host)
    if not host:
        return False
    for suffix in _GMAIL_SUFFIXES:
        if _suffix_match(host, suffix):
            return True
    if _suffix_match(host, "scholar.googleusercontent.com"):
        return True
    if host == "scholar.l.google.com":
        return True
    if is_scholar_host(host):
        return True
    return False


def _sni_extension(ext):
    if len(ext) < 2:
        return None
    list_len = struct.unpack_from("!H", ext, 0)[0]
    if 2 + list_len > len(ext):
        return None
    end = 2 + list_len
    index = 2
    while index + 3 <= end:
        name_type = ext[index]
        name_len = struct.unpack_from("!H", ext, index + 1)[0]
        index += 3
        if index + name_len > end:
            return None
        if name_type == 0:
            try:
                return ext[index:index + name_len].decode("ascii")
            except UnicodeDecodeError:
                return None
        index += name_len
    return None


def _parse_client_hello_body(body):
    """Return ('sni', host_or_None). A full body we cannot read has no usable SNI.

    Callers only invoke this once the handshake length says `body` is complete,
    so a short buffer is a malformed hello (treat as no SNI -> WARP), not a
    reason to wait for more bytes.
    """
    try:
        if len(body) < 35:
            return "sni", None
        index = 34  # legacy_version(2) + random(32)
        session_len = body[index]
        index += 1
        if session_len > 32 or index + session_len + 2 > len(body):
            return "sni", None
        index += session_len
        cipher_len = struct.unpack_from("!H", body, index)[0]
        index += 2
        if cipher_len < 2 or cipher_len % 2 or index + cipher_len + 1 > len(body):
            return "sni", None
        index += cipher_len
        comp_len = body[index]
        index += 1
        if comp_len < 1 or index + comp_len > len(body):
            return "sni", None
        index += comp_len
        if index == len(body):
            return "sni", None
        if index + 2 > len(body):
            return "sni", None
        ext_len = struct.unpack_from("!H", body, index)[0]
        index += 2
        ext_end = index + ext_len
        if ext_end > len(body):
            return "sni", None
        while index + 4 <= ext_end:
            etype, elen = struct.unpack_from("!HH", body, index)
            index += 4
            if index + elen > ext_end:
                return "sni", None
            if etype == 0:
                return "sni", _sni_extension(body[index:index + elen])
            index += elen
        return "sni", None
    except (IndexError, struct.error):
        return "sni", None


def parse_tls_client_hello(buf):
    """Parse one or more TLS records.

    Returns (status, hostname):
      need-more  — looks like TLS but the ClientHello is incomplete
      sni        — ClientHello parsed; hostname may be None
      not-tls    — not a ClientHello
    """
    if not buf:
        return "need-more", None
    if buf[0] != 0x16:
        return "not-tls", None

    index = 0
    handshake = b""
    while True:
        if index + 5 > len(buf):
            return "need-more", None
        if buf[index] != 0x16:
            return "not-tls", None
        rec_len = struct.unpack_from("!H", buf, index + 3)[0]
        if rec_len > 20000:
            return "not-tls", None
        if index + 5 + rec_len > len(buf):
            return "need-more", None
        handshake += buf[index + 5:index + 5 + rec_len]
        index += 5 + rec_len
        if len(handshake) < 4:
            continue
        if handshake[0] != 0x01:
            return "not-tls", None
        hs_len = int.from_bytes(handshake[1:4], "big")
        if hs_len > 65535:
            return "not-tls", None
        if len(handshake) < 4 + hs_len:
            continue
        return _parse_client_hello_body(handshake[4:4 + hs_len])


_HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"CONNECT ",
    b"PATCH ",
    b"TRACE ",
)


def looks_like_http_start(data):
    """Return 'yes', 'maybe' (still a prefix of a method) or 'no'."""
    for method in _HTTP_METHODS:
        if data.startswith(method):
            return "yes"
        if method.startswith(data):
            return "maybe"
    return "no"


def parse_http_host(data):
    """Return ('need-more', None), ('http', host_or_None) or ('not-http', None)."""
    kind = looks_like_http_start(data)
    if kind == "no":
        return "not-http", None
    if kind == "maybe":
        return "need-more", None
    if b"\r\n\r\n" not in data:
        if len(data) > 8192:
            return "not-http", None
        return "need-more", None
    head = data.split(b"\r\n\r\n", 1)[0]
    host = None
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"host:"):
            raw = line.split(b":", 1)[1].strip()
            try:
                host = raw.decode("ascii")
            except UnicodeDecodeError:
                try:
                    host = raw.decode("latin1")
                except Exception:
                    host = None
            break
    return "http", host


def classify(data):
    """Return ('need-more'|'direct'|'warp', hostname_or_None).

    'direct' is only returned when a complete SNI or Host names Scholar or
    Gmail. Incomplete or unrecognized bytes stay 'need-more' or 'warp'.
    """
    if not data:
        return "need-more", None
    if data[0] == 0x16:
        status, host = parse_tls_client_hello(data)
        if status == "need-more":
            return "need-more", None
        normalized = norm_host(host) if host else None
        if status == "sni" and normalized and is_direct_host(normalized):
            return "direct", normalized
        return "warp", normalized
    kind = looks_like_http_start(data)
    if kind == "no":
        return "warp", None
    status, host = parse_http_host(data)
    if status == "need-more":
        return "need-more", None
    normalized = norm_host(host) if host else None
    if status == "http" and normalized and is_direct_host(normalized):
        return "direct", normalized
    return "warp", normalized


def build_client_hello(server_name=None, random_prefix=b"", prefix_ext=b""):
    """Minimal TLS ClientHello. Used by --self-test and the unit tests.

    random_prefix is copied into the 32-byte random so a test can prove we
    parse the SNI extension rather than searching the record for a hostname.
    """
    random = (random_prefix + (b"\x11" * 32))[:32]
    extensions = prefix_ext
    if server_name is not None:
        name = server_name.encode("ascii")
        sni_body = struct.pack("!HBH", 3 + len(name), 0, len(name)) + name
        extensions += struct.pack("!HH", 0, len(sni_body)) + sni_body
    body = (
        b"\x03\x03"
        + random
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def original_dst(conn):
    data = conn.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
    family = struct.unpack_from("=H", data, 0)[0]
    if family != socket.AF_INET:
        raise OSError("unsupported original family %s" % (family,))
    port = struct.unpack_from("!H", data, 2)[0]
    ip = socket.inet_ntoa(data[4:8])
    return ip, port


def recvall(sock, size):
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("short SOCKS5 read")
        buf += chunk
    return buf


def tune_outbound(sock):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, BYPASS_MARK)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)


def assert_mark_allowed():
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, BYPASS_MARK)
    except OSError as exc:
        raise SystemExit(
            "warp-google-split: cannot set SO_MARK %#x (%s). "
            "The splitter must run as root so direct Scholar/Gmail "
            "connections can bypass the REDIRECT rule. Without the mark "
            "those connections would loop back into this process."
            % (BYPASS_MARK, exc)
        )
    finally:
        probe.close()


def new_outbound():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tune_outbound(sock)
    return sock


def direct_connect(ip, port):
    sock = new_outbound()
    try:
        sock.settimeout(10)
        sock.connect((ip, port))
        sock.settimeout(None)
        return sock
    except Exception:
        sock.close()
        raise


def socks_connect(ip, port):
    sock = new_outbound()
    try:
        sock.settimeout(10)
        sock.connect((SOCKS_HOST, SOCKS_PORT))
        sock.sendall(b"\x05\x01\x00")
        greeting = recvall(sock, 2)
        if greeting != b"\x05\x00":
            raise ConnectionError("WARP SOCKS5 rejected no-auth: %r" % (greeting,))
        request = b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack("!H", port)
        sock.sendall(request)
        header = recvall(sock, 4)
        if header[0] != 5 or header[1] != 0:
            raise ConnectionError("WARP SOCKS5 connect failed: %r" % (header,))
        atyp = header[3]
        if atyp == 1:
            recvall(sock, 6)
        elif atyp == 4:
            recvall(sock, 18)
        elif atyp == 3:
            length = recvall(sock, 1)[0]
            recvall(sock, length + 2)
        else:
            raise ConnectionError("WARP SOCKS5 bad atyp %s" % (atyp,))
        sock.settimeout(None)
        return sock
    except Exception:
        sock.close()
        raise


def peek_decision(conn):
    """Peek (do not consume) until SNI/Host is known, or give up to WARP."""
    conn.setblocking(False)
    data = b""
    started = time.monotonic()
    first_deadline = started + FIRST_BYTE_TIMEOUT
    hello_deadline = started + HELLO_TIMEOUT
    while True:
        action, host = classify(data) if data else ("need-more", None)
        if action != "need-more":
            return action, host
        if len(data) >= MAX_PEEK:
            return "warp", host
        now = time.monotonic()
        deadline = hello_deadline if data else first_deadline
        timeout = deadline - now
        if timeout <= 0:
            # No client bytes: the server speaks first (SMTP, etc.).
            # Partial hello we could not finish: do not guess "direct".
            return "warp", host
        readable, _, _ = select.select([conn], [], [], timeout)
        if not readable:
            continue
        try:
            chunk = conn.recv(MAX_PEEK, socket.MSG_PEEK)
        except BlockingIOError:
            continue
        except InterruptedError:
            continue
        except OSError:
            return "warp", host
        if not chunk:
            # Peer closed before a complete ClientHello or HTTP request.
            return "warp", host
        data = chunk


def pipe(src, dst):
    try:
        while True:
            buf = src.recv(65536)
            if not buf:
                break
            dst.sendall(buf)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def relay(left, right):
    threads = (
        threading.Thread(target=pipe, args=(left, right), daemon=True),
        threading.Thread(target=pipe, args=(right, left), daemon=True),
    )
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


def _write_stats():
    path = "/run/warp-google/stats"
    try:
        tmp = path + ".tmp"
        with open(tmp, "w") as handle:
            handle.write("direct=%s\nwarp=%s\n" % (_STATS["direct"], _STATS["warp"]))
        os.replace(tmp, path)
    except OSError:
        pass


def note(kind, host, ip, port):
    with _STATS_LOCK:
        _STATS[kind] = _STATS.get(kind, 0) + 1
    _write_stats()
    if kind != "direct":
        debug("warp host=%s dst=%s:%s" % (host, ip, port))
        return
    now = time.monotonic()
    with _LOG_LOCK:
        last = _LAST_DIRECT_LOG.get(host, 0)
        if now - last < 30:
            return
        _LAST_DIRECT_LOG[host] = now
    level = syslog.LOG_INFO if syslog is not None else 6
    log(level, "direct host=%s dst=%s:%s (default route, not WARP)" % (host, ip, port))


def handle_client(conn):
    peer = None
    host = None
    ip = "?"
    port = 0
    try:
        try:
            ip, port = original_dst(conn)
        except OSError as exc:
            debug("no original destination: %s" % (exc,))
            return
        if ip.startswith("127."):
            debug("drop local original destination %s:%s" % (ip, port))
            return
        action, host = peek_decision(conn)
        conn.setblocking(True)
        conn.settimeout(None)
        if action == "direct":
            peer = direct_connect(ip, port)
            note("direct", host, ip, port)
        else:
            peer = socks_connect(ip, port)
            note("warp", host, ip, port)
        relay(conn, peer)
    except Exception as exc:
        # Resets and timeouts are normal when a tab is closed or WARP is down.
        if not isinstance(exc, (ConnectionError, socket.timeout, TimeoutError, BrokenPipeError)):
            level = syslog.LOG_INFO if syslog is not None else 6
            log(level, "closed host=%s dst=%s:%s: %s" % (host, ip, port, exc))
        else:
            debug("closed host=%s dst=%s:%s: %s" % (host, ip, port, exc))
    finally:
        try:
            conn.close()
        except OSError:
            pass
        if peer is not None:
            try:
                peer.close()
            except OSError:
                pass


def write_pid():
    try:
        with open("/run/warp-google/split.pid", "w") as handle:
            handle.write("%s\n" % (os.getpid(),))
    except OSError:
        pass


def serve():
    assert_mark_allowed()
    if syslog is not None:
        try:
            syslog.openlog("warp-google-split", syslog.LOG_PID, syslog.LOG_DAEMON)
        except Exception:
            pass
    listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listen.bind((LISTEN_HOST, LISTEN_PORT))
    except OSError as exc:
        raise SystemExit(
            "warp-google-split: cannot bind %s:%s (%s). "
            "An old redsocks from a previous install may still be running."
            % (LISTEN_HOST, LISTEN_PORT, exc)
        )
    listen.listen(256)
    listen.settimeout(1.0)
    stop = threading.Event()

    def _stop(signum, _frame):
        stop.set()
        try:
            listen.close()
        except OSError:
            pass

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    write_pid()
    level = syslog.LOG_INFO if syslog is not None else 6
    log(
        level,
        "listening %s:%s -> WARP socks %s:%s mark=%#x; "
        "direct by SNI/Host: Google Scholar and Gmail; "
        "other redirected TCP stays on WARP. "
        "Shared names (www.google.com, accounts.google.com, drive, gstatic) "
        "are not excluded."
        % (LISTEN_HOST, LISTEN_PORT, SOCKS_HOST, SOCKS_PORT, BYPASS_MARK),
    )
    while not stop.is_set():
        try:
            conn, _addr = listen.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        threading.Thread(target=handle_client, args=(conn,), daemon=True).start()
    try:
        listen.close()
    except OSError:
        pass


def self_test():
    """Offline checks that do not need iptables or WARP. Exit 1 on failure."""
    failures = []

    def check(cond, msg):
        if not cond:
            failures.append(msg)

    scholar = build_client_hello(
        "scholar.google.com",
        random_prefix=b"www.google.com",
        prefix_ext=struct.pack("!HH", 0x1234, 4) + b"abcd",
    )
    action, host = classify(scholar)
    check(action == "direct" and host == "scholar.google.com", "scholar sni %s %s" % (action, host))
    # The decoy hostname in random/extension padding must not win.
    check(b"www.google.com" in scholar, "fixture missing decoy")

    web = build_client_hello("www.google.com", random_prefix=b"scholar.google.com")
    action, host = classify(web)
    check(action == "warp" and host == "www.google.com", "search sni %s %s" % (action, host))

    for name in (
        "mail.google.com",
        "gmail.com",
        "imap.gmail.com",
        "smtp.gmail.com",
        "googlemail.com",
        "mail-attachment.google.com",
        "gmail.googleapis.com",
        "scholar.google.co.uk",
        "scholar.google.com.hk",
        "www.scholar.google.com",
        "scholar.l.google.com",
        "scholar.googleusercontent.com",
    ):
        action, host = classify(build_client_hello(name))
        check(action == "direct" and host == name, "expected direct %s got %s %s" % (name, action, host))

    for name in (
        "accounts.google.com",
        "drive.google.com",
        "docs.google.com",
        "clients6.google.com",
        "ssl.gstatic.com",
        "lh3.googleusercontent.com",
        "chat.google.com",
        "notgmail.com",
        "scholars.google.com",
    ):
        action, host = classify(build_client_hello(name))
        check(action == "warp" and host == name, "expected warp %s got %s %s" % (name, action, host))

    action, _host = classify(scholar[:5])
    check(action == "need-more", "short hello %s" % (action,))

    http = b"GET / HTTP/1.1\r\nHost: mail.google.com\r\n\r\n"
    action, host = classify(http)
    check(action == "direct" and host == "mail.google.com", "http gmail %s %s" % (action, host))
    http = b"GET / HTTP/1.1\r\nHost: www.google.com\r\n\r\n"
    action, host = classify(http)
    check(action == "warp" and host == "www.google.com", "http search %s %s" % (action, host))
    action, _host = classify(b"\x00\x01\x02\x03")
    check(action == "warp", "binary %s" % (action,))

    if failures:
        for item in failures:
            print("FAIL " + item, file=sys.stderr)
        return 1
    print("warp-google-split self-test ok")
    return 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    apply_config()
    # --foreground is the normal mode (systemd execs us). Accepted so the
    # unit file can say so explicitly; there is no daemonize path.
    serve()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
