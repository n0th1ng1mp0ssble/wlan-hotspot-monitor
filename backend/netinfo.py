# -*- coding: utf-8 -*-
"""网卡枚举：名字必须与「网络连接」里显示的一致，否则共享/开热点都按名对不上。

数据来源（都不需要管理员）：

1. ``ipconfig /all``  —— 别名、驱动描述、IPv4/IPv6/网关/DNS/MAC/媒体状态
2. ``route print -4`` —— 接口索引 + 默认路由（判断哪张网卡在承载上网）
3. ``arp -a``         —— 每张网卡上能看到的真实邻居
4. ``shellnames``     —— 尽力拿到 Windows 界面显示的网卡名（本机被策略拦，可退回）

关键点：ipconfig 的标题行形如 ``<类型> <别名>:``，别名里可能自带空格
（``以太网 3``），也可能是驱动名（``VMware Network Adapter VMnet1``）。
这里按“行尾冒号 + 已知类型前缀”切出别名，再用 ``描述`` 字段补驱动描述，
保证别名和你在系统设置里看到的一样。
"""

from __future__ import annotations

import os
import re
import socket
import time

import apmode

try:
    import shellnames
except Exception:  # pragma: no cover
    shellnames = None

# 行尾冒号（ASCII 或全角）之前的部分就是“类型 + 别名”
RX_TITLE = re.compile(r"^(\S.*?)[:：]\s*$")
RX_TRAIL = re.compile(r"\s*\(\s*(?:首选|preferred|临时|temporary|deprecated|已弃用)\s*\)\s*$", re.I)
RX_MAC = re.compile(r"^[0-9A-Fa-f]{2}(?:[- ][0-9A-Fa-f]{2}){5}$")
# 没有 IP 的物理网卡也要列出来（无线网卡没连 Wi-Fi 时就是这样）
RX_HARDWARE = re.compile(
    r"(?:Wi-?Fi|Wireless|802\.11|MediaTek|Realtek|Intel|Qualcomm|Atheros|Broadcom|"
    r"Marvell|Killer|Ethernet|WLAN|Bluetooth)", re.I)

KINDS = (
    ("无线局域网适配器", "wireless"), ("Wireless LAN adapter", "wireless"),
    ("無線區域網路", "wireless"), ("무선 LAN 어댑터", "wireless"),
    ("以太网适配器", "wired"), ("Ethernet adapter", "wired"),
    ("乙太網路適配器", "wired"), ("이더넷 어댑터", "wired"),
    ("未知适配器", "unknown"), ("Unknown adapter", "unknown"),
)
KIND_NAMES = [k for k, _ in KINDS]


def kind_of_title(title: str) -> str:
    low = title.lower()
    for name, kind in KINDS:
        if low.startswith(name.lower()):
            return kind
    if "wireless" in low or "wlan" in low:
        return "wireless"
    if "ethernet" in low or "适配器" in low or "adapter" in low:
        return "wired"
    return ""


def split_title(line: str) -> tuple:
    """``以太网适配器 以太网 3:`` → ("以太网 3", 'wired')。"""
    body = line.strip()
    body = re.sub(r"[:：]\s*$", "", body)
    title_kind = kind_of_title(body)
    alias = body
    for name in KIND_NAMES:
        if body.lower().startswith(name.lower()):
            alias = body[len(name):].strip()
            break
    if not alias:
        return "", title_kind
    return alias, title_kind


def is_title(line: str) -> bool:
    """判断是不是 ipconfig 的网卡标题行（不是 ``描述. . . .`` 这种字段行）。"""
    if not line or line[0] in " \t":
        return False
    if not RX_TITLE.match(line):
        return False
    head = line.rsplit(":", 1)[0].rsplit("：", 1)[0].strip()
    if body_dots(head):
        return False
    return bool(kind_of_title(head)) or ":" in line.rstrip()[:-1] or "/" in head or True


def body_dots(text: str) -> bool:
    """``描述. . . . . .`` 这类标签：字符里点号占多数。"""
    t = text.replace(" ", "")
    return t.count(".") >= 2 and t.count(".") >= len(t) / 3


def _is_ip(v: str) -> bool:
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, v)
            return True
        except OSError:
            continue
    return False


class NetWatcher:
    def __init__(self, poll: float = 4.0):
        self.poll = poll
        self.adapters = []
        self.default_out = None
        self.arp = []
        self.updated = 0.0
        self.errors = []
        self.shell_names = None

    # ------------------------------------------------------------------
    def _ipconfig(self) -> list:
        rc, out, err = apmode.run(["ipconfig", "/all"])
        if rc != 0:
            self.errors.append("ipconfig rc=%s %s" % (rc, (err or "")[:120]))
            return []
        adapters = []
        cur = None
        last_key = ""
        for raw in out.splitlines():
            line = raw.rstrip()
            if not line.strip():
                continue
            if not line.startswith(" ") and RX_TITLE.match(line):
                head = line.rsplit(":", 1)[0].rsplit("：", 1)[0].strip()
                if body_dots(head):
                    continue
                alias, title_kind = split_title(line)
                if not alias:
                    continue
                cur = {"name": alias, "description": "", "kind_hint": title_kind,
                       "ipv4": [], "ipv6": [], "gateway": [], "dns": [],
                       "mask": "", "mac": "", "media": ""}
                adapters.append(cur)
                last_key = ""
                continue
            if cur is None:
                continue
            if ":" in line:
                key, val = line.split(":", 1)
                k = key.strip().lower()
                v = RX_TRAIL.sub("", val.strip())
                last_key = k
                if not v:
                    continue
            else:
                k = last_key
                v = RX_TRAIL.sub("", line.strip())
            if not v:
                continue
            if "描述" in k or k.startswith("description"):
                cur["description"] = v
                continue
            if RX_MAC.match(v):
                cur["mac"] = v.upper().replace("-", ":")
                continue
            ip_clean = v.split()[0] if v.split() else v
            if "(" in ip_clean:
                ip_clean = ip_clean.split("(")[0]
            is4 = "." in ip_clean and _is_ip(ip_clean)
            is6 = ":" in ip_clean and _is_ip(ip_clean.split("%")[0])
            if is4:
                if ip_clean.startswith("0.0.0.0"):
                    continue
                if "网关" in k or "gateway" in k or "閘道" in k:
                    cur["gateway"].append(ip_clean)
                elif "子网" in k or "mask" in k or "掩码" in k:
                    cur["mask"] = ip_clean
                elif "dns" in k or "服务器" in k:
                    cur["dns"].append(ip_clean)
                elif "ipv4" in k or "ip" in k:
                    cur["ipv4"].append(ip_clean)
                else:
                    cur["dns"].append(ip_clean)
            elif is6:
                cur["ipv6"].append(v)
            elif "媒体" in k or "media" in k:
                cur["media"] = v
        return adapters

    # ------------------------------------------------------------------
    def _routes(self) -> tuple:
        # 中文参数在部分系统上会让 route 直接拒绝，所以用英文接口名
        rc, out, err = apmode.run(["route", "print"])
        ifaces, defaults = {}, []
        if rc != 0:
            self.errors.append("route rc=%s" % rc)
            return ifaces, defaults
        section = ""
        for line in out.splitlines():
            if "接口列表" in line or "Interface List" in line:
                section = "list"
                continue
            m = re.match(r"^\s*(\d+)\.\.\.([0-9a-fA-F]{2}(?: [0-9a-fA-F]{2}){5})\s*\.*\s*(.+)$", line)
            if section == "list" and m:
                ifaces[int(m.group(1))] = {"ifindex": int(m.group(1)),
                                           "mac": m.group(2).upper().replace(" ", ":"),
                                           "description": m.group(3).strip()}
                continue
            if re.match(r"^\s*(活动路由|Active Routes)", line):
                section = "active"
                continue
            if section != "active":
                continue
            parts = line.split()
            if len(parts) == 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                try:
                    defaults.append({"gateway": parts[2], "iface_ip": parts[3],
                                     "metric": int(parts[4])})
                except ValueError:
                    pass
        return ifaces, defaults

    # ------------------------------------------------------------------
    def _arp(self) -> list:
        rc, out, err = apmode.run(["arp", "-a"])
        rows, iface = [], ""
        for line in out.splitlines():
            m = re.search(r"(?:Interface|接口)\s*[:：]\s*([\d.]+)", line)
            if m:
                iface = m.group(1)
                continue
            if re.match(r"\s*(?:Internet|互联网|因特网)", line):
                continue
            m = re.match(r"^\s*([\d.]+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\S+)", line)
            if not m:
                continue
            mac = m.group(2).upper().replace("-", ":")
            if mac == "FF:FF:FF:FF:FF:FF" or mac.startswith("01:00:5E") or mac.startswith("01:00:00"):
                continue
            rows.append({"ip": m.group(1), "mac": mac, "type": m.group(3), "iface_ip": iface})
        return rows

    # ------------------------------------------------------------------
    def _shell_names(self) -> dict:
        """Shell 界面名：{ipconfig 别名: Windows 显示名}，拿不到就空。"""
        if shellnames is None:
            return {}
        try:
            items, err = shellnames.enumerate_adapters()
        except Exception:
            return {}
        self.shell_names = items
        out = {}
        for display, _parse in items:
            out[display] = display
        return out

    # ------------------------------------------------------------------
    def refresh(self) -> dict:
        started = time.time()
        self.errors = []
        adapters = self._ipconfig()
        ifaces, defaults = self._routes()
        arp_rows = self._arp()
        names = self._shell_names()

        merged = []
        seen = {}
        for a in adapters:
            desc = a.get("description") or ""
            ifindex = 0
            for idx, rec in ifaces.items():
                if a.get("mac") and rec["mac"] == a["mac"]:
                    ifindex = idx
                    if not desc:
                        desc = rec["description"]
                    break
            if not desc:
                desc = a["name"]
            key = (a["name"], desc)
            if key in seen:
                continue
            seen[key] = True
            a["description"] = desc
            a["ifindex"] = ifindex
            merged.append(a)

        # 名字重复（Windows 会给同名网卡加 #2）：界面上也标出来
        counts = {}
        for a in merged:
            if a["name"] in names:
                a["windows_name"] = names[a["name"]]
            counts[a["name"]] = counts.get(a["name"], 0) + 1
        used = {}
        for a in merged:
            if counts[a["name"]] > 1:
                used[a["name"]] = used.get(a["name"], 0) + 1
                a["display_name"] = "%s #%d" % (a["name"], used[a["name"]])
            else:
                a["display_name"] = a.get("windows_name") or a["name"]

        defaults_by_ip = {}
        for d in defaults:
            cur = defaults_by_ip.get(d["iface_ip"])
            if cur is None or d["metric"] < cur["metric"]:
                defaults_by_ip[d["iface_ip"]] = d

        for a in merged:
            vendor, kind = apmode.friendly(a["description"] + " " + a["name"])
            hint = a.get("kind_hint") or ""
            if hint == "wireless":
                kind = "wifi"
            elif hint == "wired" and kind not in ("virtual", "bluetooth"):
                kind = "ethernet"
            a["vendor"] = vendor
            a["kind"] = kind
            d = next((defaults_by_ip[ip] for ip in a["ipv4"] if ip in defaults_by_ip), None)
            a["has_default"] = d is not None
            a["metric"] = d["metric"] if d else None
            a["up"] = bool(a["ipv4"]) and not a.get("media")
            a["is_loopback"] = a["ipv4"] and all(ip.startswith("127.") for ip in a["ipv4"])
            # 能被共享的网卡：IP + 网关齐全（说明它背后有真正的网络）
            a["sharable"] = bool(a["up"] and a["gateway"] and not a["is_loopback"])
            a["id"] = "ad-%d-%s" % (a.get("ifindex") or 0,
                                    re.sub(r"[^0-9a-z]", "", (a.get("mac") or a["name"]).lower())[:10])
            a["neighbours"] = [r for r in arp_rows if r["iface_ip"] in a["ipv4"]]
            a["neighbour_count"] = len(a["neighbours"])
            a["status_text"] = self._status_text(a)

        # 排序：可共享 > 无线已连接 > 有线已连接 > 未连接物理网卡 > 虚拟 > 其他
        def rank(a):
            if a["sharable"]:
                tier = 0
            elif a["kind"] == "wifi" and a["up"]:
                tier = 1
            elif a["kind"] in ("ethernet", "usb") and a["up"]:
                tier = 2
            elif a["kind"] in ("wifi", "ethernet", "usb"):
                tier = 3
            elif a["kind"] == "virtual":
                tier = 4
            else:
                tier = 5
            return (tier, a.get("metric") or 1 << 30, a["display_name"])

        merged.sort(key=rank)
        best = next((a for a in merged if a["sharable"]), None)
        self.default_out = None
        if best:
            self.default_out = {"name": best["display_name"], "id": best["id"],
                                "iface_ip": best["ipv4"][0], "gateway": best.get("gateway", [""])[0],
                                "metric": best["metric"], "kind": best["kind"]}
        self.adapters = merged
        self.arp = arp_rows
        self.updated = time.time()
        return self.snapshot(int((time.time() - started) * 1000))

    @staticmethod
    def _status_text(a: dict) -> str:
        if a["kind"] == "wifi" and not a["ipv4"] and not a["ipv6"]:
            return "未连接 Wi-Fi（连上任意 Wi-Fi 后才有 IP）"
        if a.get("media"):
            return "已断开"
        if not a["ipv4"] and not a["ipv6"]:
            return "没有 IP 地址"
        if a["kind"] == "virtual":
            return "虚拟/VPN（有默认路由）" if a["has_default"] else "虚拟/VPN（无路由）"
        if a["has_default"]:
            return "已连接 · 承载默认路由"
        return "已连接 · 没有默认路由"

    def snapshot(self, ms: int = 0) -> dict:
        try:
            host = socket.gethostname()
        except OSError:
            host = ""
        return {"hostname": host, "admin": apmode.is_admin(), "adapters": self.adapters,
                "default_out": self.default_out, "arp": self.arp, "ms": ms,
                "errors": self.errors, "updated": self.updated,
                "shell_names": bool(self.shell_names)}
