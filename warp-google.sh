#!/bin/bash

# WARP 一键脚本 - 使用 Cloudflare 官方客户端（SOCKS5 代理模式，不是全局 VPN）
# Google TCP 被 iptables REDIRECT 到本机分流器 warp-google-split：
#   Scholar / Gmail 按 TLS SNI 或 HTTP Host 直连（系统默认路由，不进 WARP）
#   其余命中规则的 Google，以及 Outlook / Office 365 / UBC 邮箱，仍进 WARP
# 不能按 IP 排除 Scholar/Gmail：它们和搜索、云端硬盘共用 Google 任播地址。

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# WARP SOCKS5 端口（避免与 tailscale 40000 冲突）
WARP_PROXY_PORT=40010
# 分流器监听端口（旧版 redsocks 也用 12345；升级时会先停掉 redsocks）
WARP_SPLIT_PORT=12345
# 分流器直连 socket 的 fwmark。nat 链在 REDIRECT 之前 RETURN 这个 mark，
# 避免 Scholar/Gmail 的直连被再次导回分流器。不是 Tailscale 的 0x80000，
# 也不安装策略路由，因此不会单独改掉系统默认路由。
WARP_SPLIT_MARK=0x574750

# 显示横幅
show_banner() {
    clear
    echo -e "${CYAN}"
    echo "╔════════════════════════════════════════════════════╗"
    echo "║     🌐 WARP 一键脚本 - Google 自动解锁 🌐           ║"
    echo "║         使用 Cloudflare 官方客户端                  ║"
    echo "╚════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

# 检查 root
[[ $EUID -ne 0 ]] && { echo -e "${RED}请使用 root 运行！${NC}"; exit 1; }

# 检测系统
if [ -f /etc/os-release ]; then
    . /etc/os-release
    OS=$ID
    VERSION=$VERSION_ID
    CODENAME=$VERSION_CODENAME
else
    echo -e "${RED}无法检测系统${NC}"; exit 1
fi

ARCH=$(dpkg --print-architecture 2>/dev/null || echo "amd64")
echo -e "${GREEN}系统: $OS $VERSION ($CODENAME) $ARCH${NC}"

# 显示当前 IP
echo -e "\n${YELLOW}当前 IP 信息:${NC}"
CURRENT_IP=$(curl -4 -s --max-time 5 ip.sb)
IP_INFO=$(curl -s --max-time 5 "http://ip-api.com/json/$CURRENT_IP?lang=zh-CN" 2>/dev/null)
echo -e "IP: ${GREEN}$CURRENT_IP${NC}"
echo -e "位置: ${GREEN}$(echo $IP_INFO | grep -oP '"country":"\K[^"]+') - $(echo $IP_INFO | grep -oP '"city":"\K[^"]+')${NC}"

# 安装 Cloudflare WARP 官方客户端
install_warp() {
    echo -e "\n${CYAN}[1/3] 安装 Cloudflare WARP 官方客户端...${NC}"
    
    case $OS in
        ubuntu|debian)
            # 清理旧的 Cloudflare 仓库配置（避免残留错误 codename）
            rm -f /etc/apt/sources.list.d/cloudflare-client.list
            rm -f /var/lib/apt/lists/pkg.cloudflareclient.com_* 2>/dev/null

            # 先安装必要依赖
            apt-get update -y >/dev/null 2>&1
            apt-get install -y gnupg curl wget lsb-release >/dev/null 2>&1

            # 添加 Cloudflare GPG 密钥
            curl -fsSL https://pkg.cloudflareclient.com/pubkey.gpg | gpg --yes --dearmor --output /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg

            # 检查 Cloudflare 仓库是否支持当前 codename，不支持则回退到 noble
            SUPPORTED_CODENAMES="noble jammy focal bionic xenial"
            REPO_CODENAME=$CODENAME
            if ! echo "$SUPPORTED_CODENAMES" | grep -qw "$CODENAME"; then
                echo -e "${YELLOW}警告: $CODENAME 暂未被 Cloudflare 仓库支持，回退到 noble${NC}"
                REPO_CODENAME=noble
            fi

            # 添加仓库
            echo "deb [arch=$ARCH signed-by=/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg] https://pkg.cloudflareclient.com/ $REPO_CODENAME main" > /etc/apt/sources.list.d/cloudflare-client.list
            
            # 安装
            apt-get update -y
            apt-get install -y cloudflare-warp
            ;;
        centos|rhel|rocky|almalinux|fedora)
            # 添加仓库
            cat > /etc/yum.repos.d/cloudflare-warp.repo << 'EOF'
[cloudflare-warp]
name=Cloudflare WARP
baseurl=https://pkg.cloudflareclient.com/rpm
enabled=1
gpgcheck=1
gpgkey=https://pkg.cloudflareclient.com/pubkey.gpg
EOF
            if command -v dnf &>/dev/null; then
                dnf install -y cloudflare-warp
            else
                yum install -y cloudflare-warp
            fi
            ;;
        *)
            echo -e "${RED}不支持的系统: $OS${NC}"
            echo -e "${YELLOW}支持的系统: Ubuntu, Debian, CentOS, RHEL, Rocky, AlmaLinux, Fedora${NC}"
            exit 1
            ;;
    esac
    
    if ! command -v warp-cli &>/dev/null; then
        echo -e "${RED}WARP 安装失败${NC}"
        exit 1
    fi
    
    echo -e "${GREEN}✓ WARP 客户端已安装${NC}"
}

# 配置 WARP
configure_warp() {
    echo -e "\n${CYAN}[2/3] 配置 WARP...${NC}"
    
    # 注册设备
    echo -e "正在注册设备..."
    warp-cli --accept-tos registration new 2>/dev/null || warp-cli --accept-tos register 2>/dev/null || true
    
    # 设置为代理模式 (不会接管全部流量，只通过 SOCKS5 代理)
    warp-cli --accept-tos mode proxy 2>/dev/null || warp-cli mode proxy 2>/dev/null || true
    
    # 设置代理端口
    warp-cli --accept-tos proxy port $WARP_PROXY_PORT 2>/dev/null || warp-cli proxy port $WARP_PROXY_PORT 2>/dev/null || true
    
    # 连接
    echo -e "正在连接 WARP..."
    warp-cli --accept-tos connect 2>/dev/null || warp-cli connect 2>/dev/null
    
    sleep 3
    
    # 显示状态
    STATUS=$(warp-cli --accept-tos status 2>/dev/null || warp-cli status 2>/dev/null)
    echo -e "状态: ${GREEN}$STATUS${NC}"
    
    echo -e "${GREEN}✓ WARP 配置完成${NC}"
}

# 配置透明代理。Google TCP 进分流器；Scholar/Gmail 按名字直连，其余走 WARP。
setup_transparent_proxy() {
    echo -e "\n${CYAN}[3/3] 配置透明代理规则...${NC}"

    # 禁用 IPv6 访问 Google（避免 IPv4/IPv6 不匹配导致被检测）
    echo -e "配置 IPv6 规则..."

    # Google IPv6 范围: 2607:f8b0::/32 。Scholar/Gmail 因此回落到 IPv4，
    # 再由下面的 SNI 分流决定直连还是 WARP。
    ip -6 route add blackhole 2607:f8b0::/32 2>/dev/null || true

    if ! grep -q "precedence ::ffff:0:0/96  100" /etc/gai.conf 2>/dev/null; then
        echo "precedence ::ffff:0:0/96  100" >> /etc/gai.conf
    fi

    # 分流器是 Python 标准库脚本，不引入第三方包。redsocks 看不到 TLS SNI，
    # 无法在共享的 Google 地址上把 Scholar/Gmail 和搜索分开，所以不再安装它。
    echo -e "安装 python3 与 iptables..."
    case $OS in
        ubuntu|debian)
            apt-get update -y >/dev/null 2>&1 || true
            apt-get install -y python3 iptables >/dev/null
            ;;
        centos|rhel|rocky|almalinux|fedora)
            if command -v dnf &>/dev/null; then
                dnf install -y python3 iptables >/dev/null
            else
                yum install -y python3 iptables >/dev/null
            fi
            ;;
    esac
    if ! command -v python3 >/dev/null 2>&1; then
        echo -e "${RED}python3 不可用。SNI 分流需要它（仅标准库）。${NC}"
        exit 1
    fi
    if ! command -v iptables >/dev/null 2>&1; then
        echo -e "${RED}iptables 不可用。${NC}"
        exit 1
    fi

    # 旧版把 redsocks 绑在 12345。升级时先停掉，避免新分流器绑定失败。
    systemctl disable --now redsocks >/dev/null 2>&1 || true
    pkill -x redsocks >/dev/null 2>&1 || true

    install_splitter_program

    mkdir -p /etc/warp-google
    cat > /etc/warp-google/split.env << EOF
# Generated by warp-google.sh. Mark must match the nat RETURN rule.
WARP_PROXY_PORT=$WARP_PROXY_PORT
WARP_SPLIT_PORT=$WARP_SPLIT_PORT
WARP_SPLIT_MARK=$WARP_SPLIT_MARK
EOF
    chmod 644 /etc/warp-google/split.env

    install_helper_program

    cat > /etc/systemd/system/warp-google.service << 'EOF'
[Unit]
Description=WARP Google transparent proxy (Scholar and Gmail direct)
After=network-online.target warp-svc.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/warp-google run
ExecStopPost=/usr/local/bin/warp-google iptables-down
Restart=on-failure
RestartSec=2
RuntimeDirectory=warp-google

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable warp-google.service >/dev/null 2>&1 || true
    if ! systemctl restart warp-google.service; then
        echo -e "${RED}分流服务启动失败。journalctl -u warp-google -n 50${NC}"
        systemctl status warp-google.service --no-pager || true
        exit 1
    fi

    echo -e "${GREEN}✓ 透明代理配置完成（Scholar/Gmail 直连，其余 Google TCP 走 WARP）${NC}"
}

install_splitter_program() {
    cat > /usr/local/bin/warp-google-split << 'WARP_GOOGLE_SPLIT_PY_EOF'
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
WARP_GOOGLE_SPLIT_PY_EOF
    chmod 755 /usr/local/bin/warp-google-split
}

install_helper_program() {
    cat > /usr/local/bin/warp-google << 'WARP_GOOGLE_HELPER_EOF'
#!/bin/bash
# iptables + lifecycle for the SNI/Host splitter.
#
# Scholar and Gmail are not excluded by IP. Their addresses are inside the
# Google CIDRs below and are shared with Search, Drive and other products
# that must still use WARP. warp-google-split accepts the redirected TCP
# connection, reads TLS SNI or the HTTP Host, and connects directly only
# for Scholar and Gmail. Those direct sockets set SO_MARK=WARP_SPLIT_MARK
# so the first rule in this chain RETURNs them. The same destination IP
# stays on WARP when the name is www.google.com or accounts.google.com.
#
# Outlook, Office 365 and UBC mail are still resolved at start and redirected.
# They are not Google anycast. The splitter sends them to WARP because the
# SNI/Host is not Scholar or Gmail. A previous version appended those IPs
# with a literal "\n", so the extra rules never matched; the append below
# uses a real newline.

ENV_FILE=/etc/warp-google/split.env
WARP_PROXY_PORT=40010
WARP_SPLIT_PORT=12345
WARP_SPLIT_MARK=0x574750

load_env() {
    [ -f "$ENV_FILE" ] || return 0
    local line key val
    while IFS= read -r line || [ -n "$line" ]; do
        line=${line%%#*}
        line=${line//$'\r'/}
        line=${line#"${line%%[![:space:]]*}"}
        [ -n "$line" ] || continue
        case "$line" in
            *=*) ;;
            *) continue ;;
        esac
        key=${line%%=*}
        val=${line#*=}
        val=${val#"${val%%[![:space:]]*}"}
        val=${val%"${val##*[![:space:]]}"}
        val=${val#\"}
        val=${val%\"}
        case "$key" in
            WARP_PROXY_PORT) WARP_PROXY_PORT=$val ;;
            WARP_SPLIT_PORT) WARP_SPLIT_PORT=$val ;;
            WARP_SPLIT_MARK) WARP_SPLIT_MARK=$val ;;
        esac
    done < "$ENV_FILE"
}

validate_env() {
    case "$WARP_PROXY_PORT" in
        ''|*[!0-9]*) echo "warp-google: bad WARP_PROXY_PORT" >&2; exit 1 ;;
    esac
    case "$WARP_SPLIT_PORT" in
        ''|*[!0-9]*) echo "warp-google: bad WARP_SPLIT_PORT" >&2; exit 1 ;;
    esac
    case "$WARP_SPLIT_MARK" in
        0x[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]*) ;;
        *) echo "warp-google: bad WARP_SPLIT_MARK" >&2; exit 1 ;;
    esac
}

# Google prefixes this script already redirected. Do not add Scholar or Gmail
# names here: a RETURN on those A records would also exempt whatever else
# shares the address. Names are decided in warp-google-split.
SERVICE_IPS="
8.8.4.0/24
8.8.8.0/24
34.0.0.0/9
35.184.0.0/13
35.192.0.0/12
35.224.0.0/12
35.240.0.0/13
64.233.160.0/19
66.102.0.0/20
66.249.64.0/19
72.14.192.0/18
74.125.0.0/16
104.132.0.0/14
108.177.0.0/17
142.250.0.0/15
172.217.0.0/16
172.253.0.0/16
173.194.0.0/16
209.85.128.0/17
216.58.192.0/19
216.239.32.0/19
"

# Non-Google mail that should still use WARP. Gmail is intentionally absent:
# removing it from this list is not enough (its IPs are already in SERVICE_IPS),
# and adding the resolved addresses back would punch a shared-IP hole.
MAIL_DOMAINS=(
    outlook.com
    office365.com
    microsoftonline.com
    smtp.office365.com
    mail.math.ubc.ca
    webmail.math.ubc.ca
    ubc.ca
)

append_domain_ips() {
    local domain ips ip
    for domain in "${MAIL_DOMAINS[@]}"; do
        ips=$(getent ahosts "$domain" 2>/dev/null | awk '{print $1}' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u || true)
        for ip in $ips; do
            if ! printf '%s\n' $SERVICE_IPS | grep -Fxq "$ip"; then
                SERVICE_IPS+=$'\n'"$ip"
            fi
        done
    done
}

valid_dest() {
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$ ]]
}

iptables_up() {
    local ip
    load_env
    validate_env
    if pgrep -x redsocks >/dev/null 2>&1; then
        pkill -x redsocks >/dev/null 2>&1 || true
        sleep 0.2
    fi
    if ! iptables -t nat -N WARP_GOOGLE 2>/dev/null; then
        iptables -t nat -F WARP_GOOGLE || exit 1
    fi
    iptables -t nat -F WARP_GOOGLE || exit 1
    # Splitter bypass. Must be before REDIRECT or direct connects loop.
    iptables -t nat -A WARP_GOOGLE \
        -m mark --mark "$WARP_SPLIT_MARK" \
        -m comment --comment "warp-google splitter bypass" \
        -j RETURN || exit 1
    iptables -t nat -A WARP_GOOGLE -d 127.0.0.0/8 -j RETURN || exit 1
    append_domain_ips
    for ip in $SERVICE_IPS; do
        valid_dest "$ip" || continue
        iptables -t nat -A WARP_GOOGLE -d "$ip" -p tcp \
            -m comment --comment "warp-google redirect to SNI splitter" \
            -j REDIRECT --to-ports "$WARP_SPLIT_PORT" || exit 1
    done
    if ! iptables -t nat -C OUTPUT -j WARP_GOOGLE 2>/dev/null; then
        iptables -t nat -A OUTPUT -j WARP_GOOGLE || exit 1
    fi
}

iptables_down() {
    while iptables -t nat -D OUTPUT -j WARP_GOOGLE 2>/dev/null; do
        :
    done
    iptables -t nat -F WARP_GOOGLE 2>/dev/null || true
    iptables -t nat -X WARP_GOOGLE 2>/dev/null || true
}

have_systemd() {
    command -v systemctl >/dev/null 2>&1 || return 1
    [ -d /run/systemd/system ] || return 1
    systemctl show-environment >/dev/null 2>&1
}

stop_splitter() {
    if [ -f /run/warp-google/split.pid ]; then
        kill "$(cat /run/warp-google/split.pid)" 2>/dev/null || true
        rm -f /run/warp-google/split.pid
    fi
    # Match the splitter binary only. This script's path does not contain it.
    pkill -f '/usr/local/bin/warp-google-split' >/dev/null 2>&1 || true
    pkill -x redsocks >/dev/null 2>&1 || true
}

run() {
    load_env
    validate_env
    iptables_up
    mkdir -p /run/warp-google
    echo "warp-google: rules loaded. Scholar and Gmail use the default route (SNI/Host). Other redirected TCP uses WARP SOCKS ${WARP_PROXY_PORT}."
    exec /usr/local/bin/warp-google-split --foreground
}

start() {
    if have_systemd && systemctl cat warp-google.service >/dev/null 2>&1; then
        systemctl restart warp-google.service
        return
    fi
    iptables_up
    mkdir -p /run/warp-google
    if ! pgrep -f '/usr/local/bin/warp-google-split' >/dev/null 2>&1; then
        nohup /usr/local/bin/warp-google-split --foreground >>/var/log/warp-google-split.log 2>&1 </dev/null &
        echo "$!" > /run/warp-google/split.pid
    fi
    echo "Google 透明代理已启动 (Scholar/Gmail 直连)"
}

stop() {
    if have_systemd && systemctl cat warp-google.service >/dev/null 2>&1; then
        systemctl stop warp-google.service
        return
    fi
    stop_splitter
    iptables_down
    echo "Google 透明代理已停止"
}

status() {
    echo "=== WARP 状态 ==="
    warp-cli status 2>/dev/null || echo "WARP 未运行"
    echo
    echo "=== SNI 分流 (Scholar/Gmail 直连，其余走 WARP) ==="
    if pgrep -f '/usr/local/bin/warp-google-split' >/dev/null 2>&1; then
        echo "运行中"
    else
        echo "未运行"
    fi
    if [ -f /run/warp-google/stats ]; then
        cat /run/warp-google/stats
    fi
    echo
    echo "=== iptables ==="
    iptables -t nat -S WARP_GOOGLE 2>/dev/null | head -30 || echo "无规则"
}

uninstall() {
    if have_systemd; then
        systemctl disable --now warp-google.service >/dev/null 2>&1 || true
        systemctl disable --now redsocks >/dev/null 2>&1 || true
    fi
    stop_splitter
    iptables_down
    ip -6 route del blackhole 2607:f8b0::/32 2>/dev/null || true
    rm -f /etc/systemd/system/warp-google.service
    rm -f /etc/redsocks.conf
    rm -f /var/log/warp-google-split.log
    rm -rf /etc/warp-google
    rm -rf /run/warp-google
    rm -f /usr/local/bin/warp-google-split
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    # Unlink after the script is loaded; the shell can finish this function.
    rm -f /usr/local/bin/warp-google
    echo "透明代理已卸载"
}

case "$1" in
    run) run ;;
    start) start ;;
    stop) stop ;;
    restart) stop; sleep 1; start ;;
    status) status ;;
    iptables-up) iptables_up ;;
    iptables-down) iptables_down ;;
    uninstall) uninstall ;;
    *)
        echo "用法: $0 {run|start|stop|restart|status|iptables-up|iptables-down|uninstall}"
        ;;
esac
WARP_GOOGLE_HELPER_EOF
    chmod 755 /usr/local/bin/warp-google
}

# 测试连接
test_connection() {
    echo -e "\n${CYAN}测试连接...${NC}"
    
    sleep 2
    
    # 测试 Google（应仍走 WARP）
    GOOGLE_TEST=$(curl -s --max-time 10 -o /dev/null -w "%{http_code}" https://www.google.com)
    if [ "$GOOGLE_TEST" = "200" ]; then
        echo -e "${GREEN}✓ Google 连接成功！${NC}"
    else
        echo -e "${YELLOW}Google 测试返回: $GOOGLE_TEST${NC}"
    fi
    
    # 显示 WARP IP
    WARP_IP=$(curl -x socks5://127.0.0.1:$WARP_PROXY_PORT -s --max-time 10 ip.sb 2>/dev/null)
    if [ -n "$WARP_IP" ]; then
        WARP_INFO=$(curl -s --max-time 5 "http://ip-api.com/json/$WARP_IP?lang=zh-CN" 2>/dev/null)
        echo -e "\nWARP IP: ${GREEN}$WARP_IP${NC}"
        echo -e "WARP 位置: ${GREEN}$(echo $WARP_INFO | grep -oP '"country":"\K[^"]+') - $(echo $WARP_INFO | grep -oP '"city":"\K[^"]+')${NC}"
    fi
}

# 创建管理脚本
create_management() {
    cat > /usr/local/bin/warp << 'EOF'
#!/bin/bash
# 管理脚本端口与主脚本保持一致
WARP_PROXY_PORT=40010

case "$1" in
    status)
        warp-cli status 2>/dev/null
        echo ""
        /usr/local/bin/warp-google status 2>/dev/null
        ;;
    start)
        warp-cli connect 2>/dev/null
        /usr/local/bin/warp-google start
        ;;
    stop)
        /usr/local/bin/warp-google stop
        warp-cli disconnect 2>/dev/null
        ;;
    restart)
        $0 stop
        sleep 2
        $0 start
        ;;
    test)
        echo "测试 Google 连接..."
        curl -s --max-time 10 -o /dev/null -w "状态码: %{http_code}\n" https://www.google.com
        ;;
    ip)
        echo "直连 IP:"
        curl -4 -s ip.sb
        echo ""
        echo "WARP IP:"
        curl -x socks5://127.0.0.1:$WARP_PROXY_PORT -s ip.sb
        echo ""
        ;;
    uninstall)
        echo "正在卸载..."
        if [ -x /usr/local/bin/warp-google ]; then
            /usr/local/bin/warp-google uninstall 2>/dev/null || true
        fi
        warp-cli disconnect 2>/dev/null || true
        systemctl disable --now warp-google.service >/dev/null 2>&1 || true
        systemctl disable --now redsocks >/dev/null 2>&1 || true
        systemctl stop warp-svc >/dev/null 2>&1 || true
        pkill -x redsocks >/dev/null 2>&1 || true
        pkill -f '/usr/local/bin/warp-google-split' >/dev/null 2>&1 || true
        while iptables -t nat -D OUTPUT -j WARP_GOOGLE 2>/dev/null; do :; done
        iptables -t nat -F WARP_GOOGLE 2>/dev/null || true
        iptables -t nat -X WARP_GOOGLE 2>/dev/null || true
        ip -6 route del blackhole 2607:f8b0::/32 2>/dev/null || true
        rm -f /etc/systemd/system/warp-google.service
        rm -f /usr/local/bin/warp-google
        rm -f /usr/local/bin/warp-google-split
        rm -f /usr/local/bin/warp
        rm -f /etc/redsocks.conf
        rm -f /var/log/warp-google-split.log
        rm -rf /etc/warp-google /run/warp-google
        systemctl daemon-reload >/dev/null 2>&1 || true
        apt-get remove -y cloudflare-warp redsocks 2>/dev/null || yum remove -y cloudflare-warp redsocks 2>/dev/null || dnf remove -y cloudflare-warp redsocks 2>/dev/null || true
        rm -f /etc/apt/sources.list.d/cloudflare-client.list
        rm -f /etc/yum.repos.d/cloudflare-warp.repo
        rm -f /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg
        echo "WARP 已卸载"
        ;;
    *)
        echo "WARP 管理工具"
        echo ""
        echo "用法: warp <命令>"
        echo ""
        echo "命令:"
        echo "  status    查看状态"
        echo "  start     启动 WARP"
        echo "  stop      停止 WARP"
        echo "  restart   重启 WARP"
        echo "  test      测试 Google"
        echo "  ip        查看 IP"
        echo "  uninstall 卸载 WARP"
        ;;
esac
EOF
    chmod +x /usr/local/bin/warp
}

# 安装主流程
do_install() {
    install_warp
    configure_warp
    setup_transparent_proxy
    create_management
    test_connection
    
    echo -e "\n${GREEN}╔════════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║            🎉 安装完成！Google 已解锁 🎉            ║${NC}"
    echo -e "${GREEN}╚════════════════════════════════════════════════════╝${NC}"
    echo -e "\n${YELLOW}Google 流量经 WARP。Google Scholar 与 Gmail 按域名直连，不经过 WARP。${NC}"
    echo -e "${YELLOW}搜索、云端硬盘等仍走 WARP。重新运行本脚本并选择安装即可升级规则。${NC}"
    echo -e "\n管理命令: ${CYAN}warp {status|start|stop|restart|test|ip|uninstall}${NC}\n"
}

# 卸载。python3 / iptables 是系统包，不在这里删除。
do_uninstall() {
    echo -e "\n${YELLOW}正在卸载 WARP...${NC}"
    if [ -x /usr/local/bin/warp-google ]; then
        /usr/local/bin/warp-google uninstall 2>/dev/null || true
    fi
    warp-cli disconnect 2>/dev/null || true
    systemctl disable --now warp-google.service >/dev/null 2>&1 || true
    systemctl disable --now redsocks >/dev/null 2>&1 || true
    systemctl stop warp-svc 2>/dev/null || true
    pkill -x redsocks >/dev/null 2>&1 || true
    pkill -f '/usr/local/bin/warp-google-split' >/dev/null 2>&1 || true

    while iptables -t nat -D OUTPUT -j WARP_GOOGLE 2>/dev/null; do :; done
    iptables -t nat -F WARP_GOOGLE 2>/dev/null || true
    iptables -t nat -X WARP_GOOGLE 2>/dev/null || true
    ip -6 route del blackhole 2607:f8b0::/32 2>/dev/null || true

    rm -f /etc/systemd/system/warp-google.service
    rm -f /usr/local/bin/warp-google
    rm -f /usr/local/bin/warp-google-split
    rm -f /usr/local/bin/warp
    rm -f /etc/redsocks.conf
    rm -f /var/log/warp-google-split.log
    rm -rf /etc/warp-google /run/warp-google
    systemctl daemon-reload 2>/dev/null || true

    case $OS in
        ubuntu|debian)
            apt-get remove -y cloudflare-warp redsocks 2>/dev/null || true
            rm -f /etc/apt/sources.list.d/cloudflare-client.list
            rm -f /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg
            ;;
        centos|rhel|rocky|almalinux|fedora)
            yum remove -y cloudflare-warp redsocks 2>/dev/null || dnf remove -y cloudflare-warp redsocks 2>/dev/null || true
            rm -f /etc/yum.repos.d/cloudflare-warp.repo
            ;;
    esac

    echo -e "${GREEN}✓ WARP 已完全卸载${NC}\n"
}

# 查看状态
do_status() {
    echo -e "\n${CYAN}══════════════ WARP 运行状态 ══════════════${NC}\n"
    
    # WARP 客户端状态
    echo -e "${YELLOW}【WARP 客户端】${NC}"
    if command -v warp-cli &>/dev/null; then
        warp-cli status 2>/dev/null || echo "未运行"
    else
        echo -e "${RED}未安装${NC}"
    fi
    
    echo ""
    
    echo -e "${YELLOW}【SNI 分流】${NC}"
    if pgrep -f '/usr/local/bin/warp-google-split' >/dev/null 2>&1; then
        echo -e "${GREEN}运行中（Scholar/Gmail 直连）${NC}"
    else
        echo -e "${RED}未运行${NC}"
    fi
    if [ -f /run/warp-google/stats ]; then
        cat /run/warp-google/stats
    fi

    echo ""

    echo -e "${YELLOW}【iptables 规则】${NC}"
    iptables -t nat -S WARP_GOOGLE 2>/dev/null | head -8 || echo -e "${RED}无规则${NC}"
    
    echo -e "\n${CYAN}════════════════════════════════════════════${NC}\n"
}

# 查看 IP
do_show_ip() {
    echo -e "\n${CYAN}══════════════ IP 信息 ══════════════${NC}\n"
    
    echo -e "${YELLOW}【直连 IP】${NC}"
    DIRECT_IP=$(curl -4 -s --max-time 5 ip.sb)
    DIRECT_INFO=$(curl -s --max-time 5 "http://ip-api.com/json/$DIRECT_IP?lang=zh-CN" 2>/dev/null)
    echo -e "IP: ${GREEN}$DIRECT_IP${NC}"
    echo -e "位置: $(echo $DIRECT_INFO | grep -oP '"country":"\K[^"]+') - $(echo $DIRECT_INFO | grep -oP '"city":"\K[^"]+')\n"
    
    echo -e "${YELLOW}【WARP IP】${NC}"
    WARP_IP=$(curl -x socks5://127.0.0.1:$WARP_PROXY_PORT -s --max-time 5 ip.sb 2>/dev/null)
    if [ -n "$WARP_IP" ]; then
        WARP_INFO=$(curl -s --max-time 5 "http://ip-api.com/json/$WARP_IP?lang=zh-CN" 2>/dev/null)
        echo -e "IP: ${GREEN}$WARP_IP${NC}"
        echo -e "位置: $(echo $WARP_INFO | grep -oP '"country":"\K[^"]+') - $(echo $WARP_INFO | grep -oP '"city":"\K[^"]+')\n"
    else
        echo -e "${RED}无法获取 (WARP 可能未运行)${NC}\n"
    fi
    
    echo -e "${CYAN}══════════════════════════════════════${NC}\n"
}

# 测试 Google 连接
do_test_google() {
    echo -e "\n${CYAN}测试 Google 连接...${NC}"
    RESULT=$(curl -s --max-time 10 -o /dev/null -w "%{http_code}" https://www.google.com)
    if [ "$RESULT" = "200" ]; then
        echo -e "${GREEN}✓ Google 连接成功！状态码: $RESULT${NC}\n"
    else
        echo -e "${RED}✗ Google 连接失败，状态码: $RESULT${NC}\n"
    fi
}

# 启动服务
do_start() {
    echo -e "\n${CYAN}启动 WARP 服务...${NC}"
    warp-cli connect 2>/dev/null
    /usr/local/bin/warp-google start 2>/dev/null
    echo -e "${GREEN}✓ WARP 已启动${NC}\n"
}

# 停止服务
do_stop() {
    echo -e "\n${CYAN}停止 WARP 服务...${NC}"
    /usr/local/bin/warp-google stop 2>/dev/null
    warp-cli disconnect 2>/dev/null
    echo -e "${GREEN}✓ WARP 已停止${NC}\n"
}

# 显示菜单
show_menu() {
    echo -e "${YELLOW}请选择操作:${NC}\n"
    echo -e "  ${GREEN}1.${NC} 安装 WARP (解锁 Google)"
    echo -e "  ${GREEN}2.${NC} 卸载 WARP"
    echo -e "  ${GREEN}3.${NC} 查看状态"
    echo -e "  ${GREEN}0.${NC} 退出\n"
    
    read -p "请输入选项 [0-3]: " choice </dev/tty
    
    case $choice in
        1) do_install ;;
        2) do_uninstall ;;
        3) do_status; do_show_ip; do_test_google ;;
        0) echo -e "\n${GREEN}再见！${NC}\n"; exit 0 ;;
        *) echo -e "\n${RED}无效选项${NC}\n" ;;
    esac
}

# 主入口
main() {
    show_banner
    
    # 检查 root
    [[ $EUID -ne 0 ]] && { echo -e "${RED}请使用 root 运行！${NC}"; exit 1; }
    
    # 检测系统
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        OS=$ID
        VERSION=$VERSION_ID
        CODENAME=$VERSION_CODENAME
    else
        echo -e "${RED}无法检测系统${NC}"; exit 1
    fi
    
    ARCH=$(dpkg --print-architecture 2>/dev/null || echo "amd64")
    echo -e "${GREEN}系统: $OS $VERSION ($CODENAME) $ARCH${NC}\n"
    
    show_menu
}

main
