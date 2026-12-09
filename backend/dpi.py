# -*- coding: utf-8 -*-
"""Layer-2..4 dissector used by the packet inspector.

Every simulated frame is built byte by byte (``core.synth``), then parsed here
exactly like an independent analyser would: Ethernet / 802.1Q / 802.11 data,
ARP, IPv4, IPv6, ICMP, TCP, UDP, DHCP, mDNS, DNS, NTP, TLS ClientHello (SNI,
ALPN, version, cipher suites) and QUIC Initial (SNI inside the CRYPTO frame).

The important property: the *host* shown next to a packet is derived from the
bytes (the SNI extension of a ClientHello or the QUIC Initial), not from the
generator's intent.  When that is impossible - an encrypted session
continuation, an ESNI/ECH hello, a TLS 1.2 stream whose handshake has scrolled
by - the dissector says ``无需/无法提取`` and the platform is marked "由行为推断".
"""

from __future__ import annotations

import struct



def _mac_text(b) -> str:
    return ":".join("%02X" % x for x in b)


def _pack_u16(v) -> bytes:
    return struct.pack("!H", int(v) & 0xFFFF)
from data import platforms

ETH_TYPES = {0x0800: "IPv4", 0x86DD: "IPv6", 0x0806: "ARP", 0x8100: "802.1Q", 0x88CC: "LLDP"}

TCP_FLAGS = [(0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"), (0x20, "URG")]

TLS_CONTENT = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData", 24: "Heartbeat"}
TLS_HS = {1: "ClientHello", 2: "ServerHello", 11: "Certificate", 12: "ServerKeyExchange",
          14: "ServerHelloDone", 16: "ClientKeyExchange", 20: "Finished", 8: "EncryptedExtensions"}


def _u16(b, o):
    return struct.unpack_from("!H", b, o)[0]


def _u24(b, o):
    return (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]


# ---------------------------------------------------------------------------
# TLS helpers
# ---------------------------------------------------------------------------

def tls_parse(rec: bytes) -> dict:
    out = {"here": "", "sni": "", "alpn": [], "tls_version": "", "ciphers": [],
           "records": [], "hs_type": "", "grease": False, "encrypted": False,
           "random": ""}
    if len(rec) < 5:
        return out
    ctype = rec[0]
    major, minor = rec[1], rec[2]
    out["here"] = "TLS %d.%d %s" % (major, minor - (1 if major == 3 and minor >= 1 else 0),
                                    TLS_CONTENT.get(ctype, "type %d" % ctype)) if major == 3 else \
        "TLS %x.%x %s" % (major, minor, TLS_CONTENT.get(ctype, ""))
    if ctype == 23:
        out["encrypted"] = True
        out["here"] = "TLS Application Data（HTTP/2 帧已被加密）"
        return out
    if ctype != 22:
        if ctype == 20:
            out["here"] = "ChangeCipherSpec"
        return out
    if len(rec) < 9:
        return out
    hs_type = rec[5]
    out["hs_type"] = TLS_HS.get(hs_type, "Handshake(%d)" % hs_type)
    out["here"] = "TLS Handshake: %s" % out["hs_type"]
    body_len = _u24(rec, 6)
    hs = rec[9:9 + body_len]
    if hs_type == 1 and len(hs) > 34:
        try:
            _parse_client_hello(hs, out)
        except (struct.error, IndexError):
            out["here"] = "TLS ClientHello（结构异常，按不可解析处理）"
    return out


def _parse_client_hello(hs: bytes, out: dict):
    """Fill ``out`` from a handshake body that starts with the ClientHello."""
    if True:
        legacy = _u16(hs, 0)
        # TLS 1.3 still puts 0x0303 here; the real version is in supported_versions
        out["tls_version"] = "TLS 1.2" if legacy != 0x0303 else ""
        out["random"] = hs[2:34].hex()
        o = 34
        sid_len = hs[o]
        o += 1 + sid_len
        cs_len = _u16(hs, o)
        o += 2
        ciphers = []
        for i in range(0, cs_len, 2):
            if o + i + 2 <= len(hs):
                ciphers.append(_u16(hs, o + i))
        out["ciphers"] = [platforms.CIPHERS.get(c, "0x%04x" % c) for c in ciphers if c not in platforms.TLS_GREASE]
        out["grease"] = any(c in platforms.TLS_GREASE for c in ciphers)
        o += cs_len
        comp_len = hs[o]
        o += 1 + comp_len
        if o + 2 <= len(hs):
            ext_len = _u16(hs, o)
            o += 2
            end = min(len(hs), o + ext_len)
            has_versions = False
            while o + 4 <= end:
                etype = _u16(hs, o)
                elen = _u16(hs, o + 2)
                ebody = hs[o + 4:o + 4 + elen]
                if etype == 0 and len(ebody) >= 5:
                    # SNI: list length, type, name length, name
                    nlen = _u16(ebody, 3)
                    try:
                        out["sni"] = ebody[5:5 + nlen].decode("ascii", "replace")
                    except Exception:
                        out["sni"] = ""
                elif etype == 0x10 and len(ebody) >= 3:
                    listlen = _u16(ebody, 0)
                    p = 2
                    while p < 2 + listlen and p < len(ebody):
                        n = ebody[p]
                        proto = ebody[p + 1:p + 1 + n].decode("ascii", "replace")
                        out["alpn"].append(platforms.ALPN_LABEL.get(proto, proto))
                        p += 1 + n
                elif etype == 0x2B and len(ebody) >= 2:
                    has_versions = True
                    supported = [_u16(ebody, i) for i in range(1, len(ebody) - 1, 2)]
                    for v in supported:
                        if v == 0x0304:
                            out["tls_version"] = "TLS 1.3"
                        elif v == 0x0303 and out["tls_version"] != "TLS 1.3":
                            out["tls_version"] = "TLS 1.2"
                o += 4 + elen
            if not has_versions and not out["tls_version"]:
                out["tls_version"] = "TLS 1.2" if legacy == 0x0303 else "TLS 1.1/1.0"


def quic_parse(payload: bytes) -> dict:
    """Best-effort QUIC parser.

    Only the *client Initial* can be read: the TLS ClientHello lives inside a
    CRYPTO frame there.  Nothing after that is decodable without the connection
    keys, so the 1-RTT (short header) packets are reported as protected.
    """
    out = {"version": "", "dcid": "", "sni": "", "alpn": [], "tls": {},
           "initial": False,
           "note": "QUIC 载荷已用 header 保护加密，仅能从客户端 Initial 的 CRYPTO 帧取 SNI"}
    if len(payload) < 7:
        return out
    first = payload[0]
    long_header = bool(first & 0x80)
    if not long_header:
        out["version"] = ""
        return out
    out["version"] = ".".join(str(x) for x in payload[1:5])
    dcid_len = payload[5]
    out["dcid"] = payload[6:6 + dcid_len].hex().upper()
    # locate the TLS ClientHello by its handshake signature (type 1 + 3-byte len)
    try:
        for i in range(6, min(len(payload), 220)):
            if payload[i] == 0x01 and i + 4 < len(payload):
                hl = (payload[i + 1] << 16) | (payload[i + 2] << 8) | payload[i + 3]
                if 40 < hl < 3000 and i + 4 + hl <= len(payload):
                    rec = b"\x16\x03\x01" + _pack_u16(hl + 4) + payload[i:i + 4 + hl]
                    tls = tls_parse(rec)
                    out["tls"] = tls
                    out["sni"] = tls.get("sni", "")
                    out["alpn"] = tls.get("alpn", [])
                    out["initial"] = bool(out["sni"])
                    break
    except (struct.error, IndexError):
        # 随机字节里撞出的“假 ClientHello”：当作不可解析，绝不能让解析器崩掉
        out["sni"] = ""
        out["initial"] = False
    return out


# ---------------------------------------------------------------------------
# DNS helpers
# ---------------------------------------------------------------------------

def dns_name(buf: bytes, off: int):
    labels = []
    guard = 0
    while off < len(buf) and guard < 64:
        ln = buf[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            off += 2
            break
        labels.append(buf[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln
        guard += 1
    return ".".join(labels), off


def dns_parse(buf: bytes) -> dict:
    out = {"id": 0, "qr": "", "qname": "", "answers": [], "rcode": ""}
    if len(buf) < 12:
        return out
    qid, flags, qd, an = struct.unpack_from("!HHHH", buf, 0)
    out["id"] = qid
    out["qr"] = "response" if flags & 0x8000 else "query"
    out["rcode"] = str(flags & 0xF)
    off = 12
    for _ in range(qd):
        out["qname"], off = dns_name(buf, off)
        off += 4
    for _ in range(an):
        try:
            name, off = dns_name(buf, off)
            rtype, _cls, ttl, rdlen = struct.unpack_from("!HHIH", buf, off)
            off += 10
            rd = buf[off:off + rdlen]
            off += rdlen
            if rtype == 1 and rdlen == 4:
                out["answers"].append({"type": "A", "name": name, "value": ".".join(str(x) for x in rd), "ttl": ttl})
            elif rtype == 28 and rdlen == 16:
                import ipaddress
                out["answers"].append({"type": "AAAA", "name": name,
                                       "value": str(ipaddress.IPv6Address(rd)), "ttl": ttl})
        except (struct.error, IndexError):
            break
    return out


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

def http_parse(buf: bytes) -> dict:
    out = {"first_line": "", "headers": {}, "method": "", "path": "", "host": "",
           "status": "", "ua": "", "os": "", "kind": ""}
    try:
        text = buf.decode("utf-8", "replace")
    except Exception:
        return out
    head = text.split("\r\n\r\n", 1)[0]
    lines = head.split("\r\n")
    out["first_line"] = lines[0] if lines else ""
    m = out["first_line"].split(" ")
    if len(m) >= 2 and m[0].isupper():
        out["method"] = m[0]
        out["path"] = m[1]
    elif len(m) >= 2 and m[0].startswith("HTTP/"):
        out["status"] = " ".join(m[1:3])
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            key = k.strip()
            # keep the first occurrence, remember duplicates
            if key in out["headers"]:
                out["headers"][key] += " | " + v.strip()
            else:
                out["headers"][key] = v.strip()
    out["host"] = out["headers"].get("Host", "")
    out["ua"] = out["headers"].get("User-Agent", "")
    if out["ua"]:
        out["os"], out["kind"] = platforms.ua_profile(out["ua"])
    return out


# ---------------------------------------------------------------------------
# the frame record
# ---------------------------------------------------------------------------

class Frame:
    """One Ethernet frame on the simulated network."""

    __slots__ = ("data", "direction", "device_id", "device_name", "platform", "host",
                 "role", "ts", "intent", "sni_hint", "note", "tags", "gw_ip",
                 "mgmt", "_parsed")

    def __init__(self, data: bytes, direction: str, device=None, platform="unknown",
                 host="", role="app", intent="", sni_hint="", note="", tags=None,
                 gw_ip="", mgmt=None):
        self.data = data
        self.direction = direction
        self.device_id = getattr(device, "id", "")
        self.device_name = getattr(device, "name", "")
        self.platform = platform
        self.host = host
        self.role = role
        self.ts = 0.0
        self.intent = intent
        self.sni_hint = sni_hint
        self.note = note
        self.tags = tags or []
        self.gw_ip = gw_ip
        self.mgmt = mgmt
        self._parsed = None

    # ------------------------------------------------------------------
    def parse(self) -> dict:
        if self._parsed is not None:
            return self._parsed
        if self.mgmt is not None:
            self._parsed = mgmt_record(self.mgmt)
            return self._parsed
        b = self.data
        d = {
            "eth": {}, "vlan": None, "l3": "", "src_ip": "", "dst_ip": "", "ttl": 0,
            "id": 0, "proto": "", "sport": None, "dport": None, "flags": "", "seq": 0,
            "ack": 0, "payload_len": 0, "dns_name": "", "dns_answers": [], "sni": "",
            "alpn": [], "tls_version": "", "ciphers": [], "http": {}, "quic": {},
            "icmp": {}, "arp": {}, "dhcp": {}, "detail": "", "host_source": "",
            "mgmt": {},
        }
        if len(b) < 14:
            self._parsed = d
            return d
        dst, src = b[0:6], b[6:12]
        et = _u16(b, 12)
        off = 14
        if et == 0x8100 and len(b) >= 18:
            d["vlan"] = _u16(b, 14) & 0x0FFF
            et = _u16(b, 16)
            off = 18
        d["eth"] = {"dst": _mac_text(dst), "src": _mac_text(src),
                    "type": ETH_TYPES.get(et, "0x%04x" % et),
                    "dst_oui": _vendor(dst), "src_oui": _vendor(src),
                    "broadcast": _mac_text(dst) == "FF:FF:FF:FF:FF:FF",
                    "multicast": bool(dst[0] & 0x01)}
        if et == 0x0806:
            d["l3"] = "ARP"
            d.update(_arp(b, off))
            d["detail"] = d["arp"].get("summary", "")
        elif et == 0x0800:
            d["l3"] = "IPv4"
            _ipv4(d, b, off)
        elif et == 0x86DD:
            d["l3"] = "IPv6"
            _ipv6(d, b, off)
        else:
            d["l3"] = ETH_TYPES.get(et, "other")
        self._parsed = d
        return d

    # ------------------------------------------------------------------
    def record(self) -> dict:
        d = self.parse()
        host = self.host
        sni = d.get("sni") or ""
        host_source = "sni" if sni else ("dns" if d.get("dns_name") else "")
        if sni:
            host = sni
            platform = platforms.platform_for_host(sni)
            inferred = False
        elif d.get("http", {}).get("host"):
            host = d["http"]["host"]
            platform = platforms.platform_for_host(host)
            host_source = "http"
            inferred = False
        elif d.get("quic", {}).get("sni"):
            host = d["quic"]["sni"]
            platform = platforms.platform_for_host(host)
            host_source = "quic-sni"
            inferred = False
        elif self.platform and self.platform != "unknown":
            platform = self.platform
            inferred = True
            host_source = host_source or "inferred"
        else:
            # neither SNI nor DNS nor Host nor an uplink hint: the packet really
            # does not say where it goes until the session is tied back to an
            # earlier handshake.  Say so instead of inventing a platform.
            platform = "unknown"
            inferred = True
            host_source = ""
        if inferred and platform != "unknown":
            self.tags = dict(self.tags or {})
            self.tags["inferred"] = True
        return {
            "seq": 0,
            "ts": self.ts,
            "dir": self.direction,
            "device_id": self.device_id,
            "device_name": self.device_name,
            "len": len(self.data),
            "platform": platform,
            "platform_name": platforms.platform_name(platform),
            "platform_group": platforms.platform_group(platform),
            "color": platforms.platform_color(platform),
            "host": host or d.get("dns_name", ""),
            "inferred": inferred,
            "host_source": host_source,
            "intent": self.intent,
            "role": self.role,
            "l3": d["l3"],
            "src_ip": d["src_ip"],
            "dst_ip": d["dst_ip"],
            "proto": d["proto"],
            "sport": d["sport"],
            "dport": d["dport"],
            "sni": sni,
            "dns_name": d.get("dns_name", ""),
            "alpn": d.get("alpn", []),
            "tls_version": d.get("tls_version", ""),
            "detail": d.get("detail", ""),
            "note": self.note,
            "tags": self.tags,
            "hex": self.data[:64].hex().upper(),
            "mgmt": d.get("mgmt") or {},
        }


def _vendor(mac: bytes) -> str:
    from data import oui
    hit = oui.lookup(_mac_text(mac))
    return hit[1] if hit else ""


def _arp(b: bytes, off: int) -> dict:
    if len(b) < off + 28:
        return {"arp": {"summary": "截断的 ARP 帧"}}
    htype, ptype, hlen, plen, op = struct.unpack_from("!HHBBH", b, off)
    sha = _mac_text(b[off + 8:off + 14])
    spa = ".".join(str(x) for x in b[off + 14:off + 18])
    tha = _mac_text(b[off + 18:off + 24])
    tpa = ".".join(str(x) for x in b[off + 24:off + 28])
    ops = {1: "请求", 2: "应答"}
    summary = "ARP %s: 谁在 %s？告诉 %s (%s)" % (ops.get(op, op), tpa, spa, sha) if op == 1 else \
        "ARP 应答: %s 位于 %s (%s)" % (spa, sha, tpa)
    return {"arp": {"op": op, "sender_mac": sha, "sender_ip": spa,
                    "target_mac": tha, "target_ip": tpa, "summary": summary},
            "src_ip": spa, "dst_ip": tpa, "proto": "ARP",
            "detail": summary}


def _ipv4(d: dict, b: bytes, off: int):
    if len(b) < off + 20:
        d["detail"] = "截断的 IPv4 报文"
        return
    vihl = b[off]
    ihl = (vihl & 0x0F) * 4
    total = _u16(b, off + 2)
    ident = _u16(b, off + 4)
    ttl = b[off + 8]
    proto = b[off + 9]
    d["ttl"] = ttl
    d["id"] = ident
    d["src_ip"] = ".".join(str(x) for x in b[off + 12:off + 16])
    d["dst_ip"] = ".".join(str(x) for x in b[off + 16:off + 20])
    payload = b[off + ihl: off + max(total, ihl)]
    d["payload_len"] = len(payload)
    if proto == 1:
        d["proto"] = "ICMP"
        _icmp(d, payload)
    elif proto == 6:
        d["proto"] = "TCP"
        _tcp(d, payload)
    elif proto == 17:
        d["proto"] = "UDP"
        _udp(d, payload)
    elif proto == 58:
        d["proto"] = "ICMPv6"
    else:
        d["proto"] = "IP(%d)" % proto


def _ipv6(d: dict, b: bytes, off: int):
    import ipaddress
    if len(b) < off + 40:
        d["detail"] = "截断的 IPv6 报文"
        return
    plen = _u16(b, off + 4)
    nxt = b[off + 6]
    hop = b[off + 7]
    d["ttl"] = hop
    d["src_ip"] = str(ipaddress.IPv6Address(b[off + 8:off + 24]))
    d["dst_ip"] = str(ipaddress.IPv6Address(b[off + 24:off + 40]))
    payload = b[off + 40: off + 40 + plen]
    d["payload_len"] = len(payload)
    if nxt == 6:
        d["proto"] = "TCP"
        _tcp(d, payload)
    elif nxt == 17:
        d["proto"] = "UDP"
        _udp(d, payload)
    elif nxt == 58:
        d["proto"] = "ICMPv6"
        if payload:
            d["icmp"] = {"type": payload[0], "code": payload[1] if len(payload) > 1 else 0}
            d["detail"] = "ICMPv6 type=%d code=%d（邻居发现/组播）" % (payload[0], payload[1] if len(payload) > 1 else 0)
    else:
        d["proto"] = "IPv6-NH(%d)" % nxt


def _tcp(d: dict, payload: bytes):
    if len(payload) < 20:
        return
    sport, dport, seq, ack, off_flags, _win = struct.unpack_from("!HHIIHH", payload, 0)
    doff = (off_flags >> 12) * 4
    flags = off_flags & 0x1FF
    d["sport"], d["dport"] = sport, dport
    d["seq"], d["ack"] = seq, ack
    d["flags"] = ",".join(n for bit, n in TCP_FLAGS if flags & bit) or "-"
    body = payload[doff:]
    d["payload_len"] = len(body)
    if dport <= 0 or dport > 65535:
        dport = sport
    # "TCP 443 → 51234" is what an analyser prints, but a DNS query over TCP 53
    # should say DNS: pick the service by the *well known* port of the pair.
    well_known = dport if dport < 1024 else (sport if sport < 1024 else dport)
    name = _svc(well_known)
    d["detail"] = "%s %d → %d [%s] len=%d" % (name, sport, dport, d["flags"], len(body))
    if not body:
        return
    if body[0] in (0x16, 0x17, 0x14, 0x15) and dport in (443, 8443, 853) or (
            body[0] in (0x16, 0x17) and body[1] == 3):
        tls = tls_parse(body)
        d["sni"] = tls.get("sni", "")
        d["alpn"] = tls.get("alpn", [])
        d["tls_version"] = tls.get("tls_version", "")
        d["ciphers"] = tls.get("ciphers", [])
        d["detail"] = tls.get("here", "") + (" · SNI=" + tls["sni"] if tls.get("sni") else "")
        if tls.get("sni"):
            d["host_source"] = "sni"
        if tls.get("grease"):
            d["detail"] += " · 含 GREASE 值"
        return
    if body[:4] == b"GET " or body[:5] == b"POST " or body[:5] == b"HEAD " or body[:4] == b"PUT ":
        h = http_parse(body)
        d["http"] = h
        d["detail"] = "%s %s%s Host=%s" % (h.get("method", "HTTP"), "", h.get("path", ""), h.get("host", ""))
        if h.get("ua"):
            d["detail"] += " · UA 标识 %s/%s" % (h.get("os") or "?", h.get("kind") or "?")
        return
    if body[:5] == b"HTTP/":
        h = http_parse(body)
        d["http"] = h
        d["detail"] = "HTTP 响应 %s Host=%s%s" % (
            h.get("status", ""), h.get("host", "?"),
            (" · Server " + h["headers"].get("Server", "")) if h.get("headers", {}).get("Server") else "")
        return
    if dport == 80 or sport == 80:
        d["detail"] = "明文 HTTP 数据 (%d 字节)" % len(body)
    elif dport in (443, 853) or sport in (443, 853):
        d["detail"] = "加密应用数据（TLS 会话继续，%d 字节）" % len(body)
    else:
        d["detail"] = "TCP 载荷 %d 字节" % len(body)


def _udp(d: dict, payload: bytes):
    if len(payload) < 8:
        return
    sport, dport, ulen = struct.unpack_from("!HHH", payload, 0)
    body = payload[8:]
    d["sport"], d["dport"] = sport, dport
    d["payload_len"] = len(body)
    if 53 in (sport, dport):
        if dport == 5353 or sport == 5353:
            pass
        dn = dns_parse(body)
        d["dns_name"] = dn["qname"]
        d["dns_answers"] = dn["answers"]
        d["proto"] = "DNS"
        if dport == 5353 or sport == 5353:
            d["proto"] = "mDNS"
        d["detail"] = "%s %s %s%s" % (d["proto"], dn["qr"], dn["qname"],
                                      (" → " + ", ".join(a["value"] for a in dn["answers"])) if dn["answers"] else "")
        return
    if dport == 5353 or sport == 5353:
        dn = dns_parse(body)
        d["proto"] = "mDNS"
        d["dns_name"] = dn["qname"]
        d["detail"] = "mDNS 应答 %s %s" % (dn["qname"], ", ".join(a["value"] for a in dn["answers"]))
        return
    if 67 in (sport, dport) or 68 in (sport, dport):
        d["proto"] = "DHCP"
        if len(body) >= 240:
            op = body[0]
            xid = "".join("%02X" % x for x in body[4:8])
            # options
            opt = {}
            i = 240
            while i + 1 < len(body):
                code = body[i]
                if code == 255:
                    break
                if code == 0:
                    i += 1
                    continue
                ln = body[i + 1]
                opt[code] = body[i + 2:i + 2 + ln]
                i += 2 + ln
            msg = opt.get(53, b"\x00")[0]
            names = {1: "Discover", 2: "Offer", 3: "Request", 5: "Ack"}
            host = opt.get(12, b"").decode("ascii", "replace")
            d["dhcp"] = {"type": names.get(msg, str(msg)), "xid": xid, "hostname": host}
            d["detail"] = "DHCP %s xid=0x%s%s" % (names.get(msg, msg), xid,
                                                  (" hostname=" + host) if host else "")
        else:
            d["detail"] = "DHCP 报文"
        return
    if 123 in (sport, dport):
        d["proto"] = "NTP"
        li_vn_mode = body[0] if body else 0
        d["detail"] = "NTP v%d 模式 %d（单播时间同步）" % (((li_vn_mode >> 3) & 0x07), li_vn_mode & 0x07)
        return
    if dport == 443 or sport == 443:
        d["proto"] = "QUIC"
        q = quic_parse(body)
        d["quic"] = q
        d["sni"] = q.get("sni", "")
        d["alpn"] = q.get("alpn", [])
        d["tls_version"] = q.get("tls", {}).get("tls_version", "")
        if q.get("version"):
            d["detail"] = "QUIC v%s DCID=%s%s" % (
                q["version"], q["dcid"],
                (" · Initial 内 CRYPTO 帧解析出 SNI=" + q["sni"]) if q.get("sni")
                else " · Initial 外（受 header 保护，无需提取 SNI）")
        else:
            d["detail"] = "QUIC 数据"
        return
    if 1900 in (sport, dport):
        d["proto"] = "SSDP"
        d["detail"] = "SSDP 发现报文"
        return
    d["proto"] = "UDP"
    d["detail"] = "UDP %d → %d len=%d" % (sport, dport, len(body))


def _icmp(d: dict, payload: bytes):
    if len(payload) < 8:
        return
    typ, code = payload[0], payload[1]
    d["icmp"] = {"type": typ, "code": code, "ident": _u16(payload, 4), "seq": _u16(payload, 6)}
    if typ in (0, 8):
        d["detail"] = "ICMP Echo %s id=%d seq=%d" % ("Reply" if typ == 0 else "Request",
                                                    _u16(payload, 4), _u16(payload, 6))
    else:
        d["detail"] = "ICMP type=%d code=%d" % (typ, code)


def _svc(port: int) -> str:
    return {80: "HTTP", 443: "HTTPS/TLS", 853: "DoT", 53: "DNS", 8080: "HTTP-alt"}.get(port, "TCP")


# ---------------------------------------------------------------------------
# public helpers
# ---------------------------------------------------------------------------

def dissect(data: bytes) -> dict:
    return Frame(data, "rx").parse()


def mgmt_record(mgmt: dict) -> dict:
    """Common shape for 802.11 management frames (assoc / deauth)."""
    return {
        "eth": {"dst": "", "src": "", "type": "802.11 管理帧", "dst_oui": "",
                "src_oui": "", "broadcast": False, "multicast": False},
        "vlan": None, "l3": "802.11", "src_ip": "", "dst_ip": "", "ttl": 0, "id": 0,
        "proto": "802.11", "sport": None, "dport": None, "flags": "", "seq": 0,
        "ack": 0, "payload_len": 0, "dns_name": "", "dns_answers": [], "sni": "",
        "alpn": [], "tls_version": "", "ciphers": [], "http": {}, "quic": {},
        "icmp": {}, "arp": {}, "dhcp": {}, "detail": mgmt.get("subtype", ""),
        "host_source": "", "mgmt": mgmt,
    }


def layer_summary(d: dict, length: int) -> list:
    """One entry per decoded layer, for the inspector's tree."""
    layers = [{"layer": "Frame", "text": "%d bytes captured" % length}]
    if d.get("mgmt"):
        m = d["mgmt"]
        layers.append({"layer": "IEEE 802.11 Management", "text": m.get("subtype", "")})
        layers.append({"layer": "    SSID", "text": m.get("ssid", "")})
        layers.append({"layer": "    BSSID", "text": m.get("bssid", "")})
        for k, label in (("status", "Status Code"), ("aid", "AID"), ("reason", "Reason Code"),
                         ("channel", "Channel"), ("rssi", "Signal"), ("rate", "Rate"),
                         ("capability", "Capability"), ("note", "说明")):
            if k in m:
                layers.append({"layer": "    " + label, "text": str(m[k])})
        return layers
    layers.append({"layer": "Ethernet II", "text": "%s → %s · %s%s" % (
                  d["eth"].get("src", "?"), d["eth"].get("dst", "?"), d["eth"].get("type", ""),
                  (" · VLAN %d" % d["vlan"]) if d.get("vlan") else "")})
    if d["l3"] == "ARP":
        a = d.get("arp", {})
        layers.append({"layer": "Address Resolution Protocol", "text": a.get("summary", "")})
        return layers
    if d["l3"] in ("IPv4", "IPv6"):
        layers.append({"layer": "Internet Protocol " + d["l3"][-1],
                       "text": "%s → %s · %s · TTL=%s · id=0x%04x" % (
                           d["src_ip"], d["dst_ip"], d["proto"], d["ttl"], d["id"])})
    if d["proto"] in ("TCP",):
        layers.append({"layer": "Transmission Control Protocol",
                       "text": "%d → %d [%s] Seq=%d Ack=%d" % (d["sport"], d["dport"],
                                                             d["flags"], d["seq"], d["ack"])})
        if d.get("http"):
            h = d["http"]
            layers.append({"layer": "Hypertext Transfer Protocol", "text": h.get("first_line", "")})
            for k in ("Host", "User-Agent", "Accept-Language", "Referer", "Server", "Content-Type"):
                if k in h.get("headers", {}):
                    layers.append({"layer": "    " + k, "text": h["headers"][k]})
        if d.get("sni") or d.get("tls_version") or d.get("ciphers") or d.get("alpn"):
            layers.append({"layer": "Transport Layer Security", "text": "%s · ALPN %s" % (
                d.get("tls_version") or "未声明", "/".join(d.get("alpn") or []) or "-")})
            if d.get("sni"):
                layers.append({"layer": "    Server Name Indication", "text": d["sni"]})
            if d.get("ciphers"):
                layers.append({"layer": "    Cipher Suites", "text": ", ".join(d["ciphers"][:6])})
            if "Application Data" in d.get("detail", ""):
                layers.append({"layer": "    Application Data", "text": "加密，无法解析 HTTP/2 头"})
    elif d["proto"] == "UDP" or d["proto"] in ("DNS", "mDNS"):
        layers.append({"layer": "User Datagram Protocol",
                       "text": "%d → %d · len=%d" % (d["sport"], d["dport"], d["payload_len"])})
        if d.get("dns_name"):
            layers.append({"layer": d["proto"] + " (" + ("mDNS" if d["proto"] == "mDNS" else "DNS") + ")",
                           "text": "查询 %s" % d["dns_name"]})
            for a in d.get("dns_answers", []):
                layers.append({"layer": "    Answer " + a["type"], "text": "%s (TTL %ss)" % (a["value"], a["ttl"])})
        if d["proto"] == "DHCP":
            layers.append({"layer": "Dynamic Host Configuration Protocol",
                           "text": "第 %s 步" % d["dhcp"].get("type")})
        if d["proto"] == "QUIC":
            q = d.get("quic", {})
            layers.append({"layer": "QUIC", "text": "version %s · DCID %s" % (q.get("version"), q.get("dcid"))})
            if q.get("sni"):
                layers.append({"layer": "    CRYPTO → TLS ClientHello", "text": "SNI = " + q["sni"]})
            layers.append({"layer": "    Payload", "text": "受 header 保护加密，应用层不可见"})
    elif d["proto"] == "NTP":
        layers.append({"layer": "Network Time Protocol", "text": d.get("detail", "")})
    elif d["proto"].startswith("ICMP"):
        layers.append({"layer": "Internet Control Message Protocol", "text": d.get("detail", "")})
    return layers
