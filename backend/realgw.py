# -*- coding: utf-8 -*-
"""真实网关：热点 + 抓包 + 设备识别 + 门户授权（真实运行，不模拟）。

组成：
  * Hotspot   —— WinRT 移动热点（SSID/密码/加密/频段可配置），真实开/关/查状态
  * Capture   —— Npcap 抓选中的网卡（默认自动选热点网卡或上行网卡）
  * Analyzer  —— 把帧变成「设备 -> 域名 -> 平台 -> 应用意图」
  * Portal    —— 本机的强制门户页 + 授权名单（按 MAC）
  * Gateway   —— 上面四件事的总控，窗口只调它

不做的事：不解密 HTTPS、不注入/改写任何帧、不伪造连接者。
"""

from __future__ import annotations

import collections
import ipaddress
import os
import re
import socket
import threading
import time

import apmode
import netinfo
import npcap
import traffic

HERE = os.path.dirname(os.path.abspath(__file__))


class Portal:
    """门户授权名单 + 登录页。默认只记名单；劫持需要额外的路由/NAT 支持。"""

    def __init__(self):
        self.lock = threading.Lock()
        self.enabled = True
        self.allowed = {}        # mac -> {"since": ts, "phone": str, "ip": str}
        self.denied = set()      # 被拉黑的 mac
        self.blocked_hits = 0
        self.last_blocked = []
        self.trials = []

    def is_allowed(self, mac: str) -> bool:
        mac = (mac or "").upper()
        if mac in self.denied:
            return False
        if not self.enabled:
            return True
        return mac in {m.upper() for m in self.allowed}

    def authorize(self, mac: str, phone: str = "", ip: str = "") -> dict:
        mac = (mac or "").upper().strip()
        if not mac:
            return {"ok": False, "error": "缺少 MAC"}
        with self.lock:
            self.allowed[mac] = {"since": time.time(), "phone": phone, "ip": ip}
            self.denied.discard(mac)
            self.trials.append({"ts": time.time(), "mac": mac, "phone": phone, "ok": True})
        return {"ok": True, "mac": mac}

    def revoke(self, mac: str) -> dict:
        mac = (mac or "").upper().strip()
        with self.lock:
            self.allowed.pop(mac, None)
        return {"ok": True}

    def deny(self, mac: str) -> dict:
        mac = (mac or "").upper().strip()
        with self.lock:
            self.denied.add(mac)
            self.allowed.pop(mac, None)
        return {"ok": True, "denied": mac}

    def undeny(self, mac: str) -> dict:
        with self.lock:
            self.denied.discard((mac or "").upper().strip())
        return {"ok": True}

    def set_enabled(self, on: bool) -> dict:
        with self.lock:
            self.enabled = bool(on)
        return {"ok": True, "enabled": self.enabled}

    def state(self) -> dict:
        with self.lock:
            return {"enabled": self.enabled, "allowed": dict(self.allowed),
                    "denied": sorted(self.denied), "blocked_hits": self.blocked_hits,
                    "trials": self.trials[-50:]}


class Gateway:
    """真实网关总控。窗口与自检脚本都只面对这一个对象。"""

    def __init__(self, log=None):
        self.lock = threading.RLock()
        self.log_sink = log or (lambda text, tag="": None)
        self.watcher = netinfo.NetWatcher()
        self.adapters = []
        self.uplink = None            # 共享给热点的上网网卡
        self.capture_adapter = None   # 抓包的网卡
        self.analyzer = None
        self.portal = Portal()
        self.hotspot = {"state": "", "ssid": "", "auth": "", "band": "",
                        "clients": [], "clientCount": 0, "maxClients": 0,
                        "capability": "", "profile": ""}
        self.running = False
        self.thread = None
        self.stats = {"frames": 0, "fed": 0, "error": "", "since": 0}
        self.npcap_ok, self.npcap_error = npcap.is_available()

    # ------------------------------------------------------------------
    def log(self, text: str, tag: str = "") -> None:
        try:
            self.log_sink(text, tag)
        except Exception:
            pass

    # ------------------------------------------------------------------
    def refresh_adapters(self):
        snap = self.watcher.refresh()
        with self.lock:
            self.adapters = snap["adapters"]
            local_ips = {ip for a in self.adapters for ip in a.get("ipv4", [])}
            nets = set()
            for a in self.adapters:
                for ip in a.get("ipv4", []):
                    mask = a.get("mask") or "255.255.255.0"
                    try:
                        nets.add(str(ipaddress.ip_network("%s/%s" % (ip, mask), strict=False)))
                    except ValueError:
                        pass
            # 热点网段优先：ICS 默认 192.168.137.0/24
            hotspot_nets = [n for n in nets if n.startswith("192.168.137.")] or []
            if self.analyzer is None:
                self.analyzer = traffic.Analyzer(local_ips=local_ips,
                                                 station_networks=hotspot_nets)
            else:
                self.analyzer.local_ips = local_ips
                if hotspot_nets:
                    self.analyzer.set_station_networks(hotspot_nets)
            if self.uplink is None:
                up = snap.get("default_out") or {}
                name = up.get("name")
                self.uplink = next((a for a in self.adapters if a["display_name"] == name), None)
            if self.capture_adapter is None:
                # 优先 192.168.137.x（ICS 热点网卡），其次上行网卡
                self.capture_adapter = next(
                    (a for a in self.adapters
                     if any(ip.startswith("192.168.137.") for ip in a.get("ipv4", []))), None
                ) or self.uplink
        return snap

    def select_uplink(self, adapter_id: str) -> dict:
        a = next((x for x in self.adapters if x["id"] == adapter_id), None)
        if a is None:
            return {"ok": False, "error": "网卡不存在"}
        with self.lock:
            self.uplink = a
        self.log("共享上行：%s %s" % (a["display_name"], (a.get("ipv4") or ["无 IP"])[0]))
        return {"ok": True, "uplink": a}

    def select_capture(self, adapter_id: str) -> dict:
        a = next((x for x in self.adapters if x["id"] == adapter_id), None)
        if a is None:
            return {"ok": False, "error": "网卡不存在"}
        with self.lock:
            self.capture_adapter = a
        self.log("抓包网卡：%s" % a["display_name"])
        return {"ok": True, "capture": a}

    # ------------------------------------------------------------------
    def hotspot_refresh(self) -> dict:
        res = apmode.hotspot_status()
        with self.lock:
            self.hotspot.update({
                "state": res.get("state", ""),
                "ssid": res.get("ssid", ""),
                "auth": res.get("auth", ""),
                "band": res.get("band", ""),
                "clients": res.get("clients") or [],
                "clientCount": res.get("clientCount") or 0,
                "maxClients": res.get("maxClients") or 0,
                "capability": res.get("capability", ""),
                "profile": (res.get("log") or [""])[0],
            })
        for line in res.get("log") or []:
            self.log(line)
        return res

    def hotspot_start(self, ssid: str, key: str, auth: str = "", band: str = "") -> dict:
        if len(key) < 8:
            return {"ok": False, "log": ["密码至少 8 位（Windows 热点要求）"]}
        res = apmode.hotspot_start(ssid, key, auth, band)
        for line in res.get("log") or []:
            self.log(line, "ok" if res.get("ok") else "err")
        if res.get("ok"):
            self.hotspot_refresh()
        return res

    def hotspot_configure(self, ssid: str, key: str, auth: str = "", band: str = "") -> dict:
        res = apmode.hotspot_configure(ssid, key, auth, band)
        for line in res.get("log") or []:
            self.log(line, "ok" if res.get("ok") else "err")
        self.hotspot_refresh()
        return res

    def hotspot_stop(self) -> dict:
        res = apmode.hotspot_stop()
        for line in res.get("log") or []:
            self.log(line, "ok" if res.get("ok") else "err")
        self.hotspot_refresh()
        return res

    # ------------------------------------------------------------------
    def capture_start(self) -> dict:
        if not self.npcap_ok:
            return {"ok": False, "error": self.npcap_error}
        target = self.capture_adapter or self.uplink
        if target is None:
            return {"ok": False, "error": "先选一张网卡"}
        ok, msg = npcap.start(target, "")
        self.log(("[抓包] " if ok else "[抓包失败] ") + msg, "ok" if ok else "err")
        if not ok:
            return {"ok": False, "error": msg}
        self.running = True
        self.stats["since"] = time.time()
        self.thread = threading.Thread(target=self._pump, name="capture-pump", daemon=True)
        self.thread.start()
        return {"ok": True, "msg": msg}

    def _pump(self):
        while self.running:
            cli = npcap.get_sniffer()
            if cli is None:
                break
            frames = cli.drain(600)
            with self.lock:
                self.stats["frames"] = cli.raw
                self.stats["error"] = cli.error
            for frame in frames:
                try:
                    self.analyzer.feed(frame)
                    self.stats["fed"] += 1
                except Exception as exc:
                    self.stats["error"] = "解析异常: %s" % exc
            if not frames:
                time.sleep(0.15)

    def capture_stop(self) -> dict:
        self.running = False
        npcap.stop()
        self.log("抓包已停止")
        return {"ok": True}

    # ------------------------------------------------------------------
    def snapshot(self) -> dict:
        snap = self.analyzer.snapshot() if self.analyzer else {
            "devices": [], "flows": [], "frames": 0, "packets": 0, "unnamed": 0,
            "plain_http": [], "timeline": []}
        with self.lock:
            snap.update({
                "hotspot": self.hotspot_cached(),
                "portal": self.portal.state(),
                "uplink": (self.uplink or {}).get("display_name", ""),
                "capture": (self.capture_adapter or {}).get("display_name", ""),
                "capture_stats": dict(self.stats),
                "running": self.running,
                "admin": apmode.is_admin(),
                "npcap": {"ok": self.npcap_ok, "error": self.npcap_error},
            })
        try:
            snap["platform_stats"] = (self.analyzer.platform_stats()
                                      if self.analyzer else [])
        except Exception:
            snap["platform_stats"] = []
        self._calc_speeds(snap["devices"])
        limits = self.limits()
        for d in snap["devices"]:
            sp = self.speed_of(d["ip"])
            tot = self.total_of(d["ip"])
            d["up_bps"] = round(sp["up"], 1)
            d["down_bps"] = round(sp["down"], 1)
            d["up_total"] = tot["up"]
            d["down_total"] = tot["down"]
            d["total"] = tot["up"] + tot["down"]
            d["limit_kbps"] = limits.get(d["ip"], 0)
        return snap


    # ------------------------------------------------------------------
    # 网速与累计用量
    # ------------------------------------------------------------------
    def _init_speed(self):
        if not hasattr(self, "_speed_prev"):
            self._speed_prev = {}      # ip -> (ts, up_bytes, down_bytes)
            self._speed = {}           # ip -> {"up": B/s, "down": B/s}
            self._total = {}           # ip -> {"up": bytes, "down": bytes}
            self._last_calc = 0.0

    def _calc_speeds(self, devices) -> None:
        self._init_speed()
        now = time.time()
        if now - self._last_calc < 0.8:
            return
        self._last_calc = now
        for d in devices:
            ip = d["ip"]
            dev = (self.analyzer.devices.get(ip) if self.analyzer else None) or {}
            cur_up = dev.get("rx", 0)       # 设备 -> 外网
            cur_down = dev.get("tx", 0)     # 外网 -> 设备
            prev = self._speed_prev.get(ip)
            if prev:
                p_ts, p_up, p_down = prev
                span = max(0.3, now - p_ts)
                self._speed[ip] = {"up": max(0.0, (cur_up - p_up) / span),
                                   "down": max(0.0, (cur_down - p_down) / span)}
            else:
                self._speed[ip] = {"up": 0.0, "down": 0.0}
            self._speed_prev[ip] = (now, cur_up, cur_down)
            self._total[ip] = {"up": cur_up, "down": cur_down}

    def speed_of(self, ip: str) -> dict:
        self._init_speed()
        return self._speed.get(ip, {"up": 0.0, "down": 0.0})

    def total_of(self, ip: str) -> dict:
        self._init_speed()
        return self._total.get(ip, {"up": 0, "down": 0})

    def set_limit(self, ip: str, kbps: float) -> dict:
        import limit as limit_mod
        self.log("[限速] %s -> %s kbps" % (ip, kbps or "不限速"), "cs")
        return limit_mod.limit(ip, kbps)

    def limits(self) -> dict:
        """只读缓存，后台刷新；界面刷新调用它不会卡。"""
        import limit as limit_mod
        try:
            return limit_mod.list_limits_bg()
        except Exception:
            return {}

    def device_summary(self, ip: str) -> str:
        return self.analyzer.summary_text(ip) if self.analyzer else ""

    def hotspot_ip(self) -> str:
        if not self.adapters:
            self.refresh_adapters()
        for a in self.adapters:
            for ip in a.get("ipv4", []):
                if ip.startswith("192.168.137."):
                    return ip
        return ""

    # ------------------------------------------------------------------
    # 热点状态缓存（hotspot_refresh 走 WinRT，单次约 1.2 秒，绝不能每帧都调）
    # ------------------------------------------------------------------
    def hotspot_cached(self) -> dict:
        """只返回缓存，永不阻塞、永不起线程。"""
        if not hasattr(self, "_hs_cache"):
            self._hs_cache = {}
            self._hs_ts = 0.0
            self._hs_thread = None
        return self._hs_cache or dict(self.hotspot)

    def refresh_hotspot_async(self, min_interval: float = 8.0) -> None:
        """需要时在后台刷新一次（界面可以在空闲时调用）。"""
        if not hasattr(self, "_hs_cache"):
            self._hs_cache = {}
            self._hs_ts = 0.0
            self._hs_thread = None
        now = time.time()
        if now - self._hs_ts < min_interval:
            return
        t = self._hs_thread
        if t is not None and t.is_alive():
            return
        self._hs_thread = threading.Thread(target=self._hs_refresh_worker, daemon=True)
        self._hs_thread.start()

    def _hs_refresh_worker(self) -> None:
        try:
            self.hotspot_refresh()
            self._hs_cache = dict(self.hotspot)
            self._hs_ts = time.time()
        except Exception:
            pass

    def pick_capture_adapter(self) -> dict:
        """抓包优先选热点网卡（能看到手机流量），其次上行网卡。

        热点刚启动时网卡可能还没有 192.168.137.x 地址，
        所以再按描述（Wi-Fi Direct）兜底，避免误选成有线网卡。
        """
        def is_hot(a):
            if any(ip.startswith("192.168.137.") for ip in (a.get("ipv4") or [])):
                return True
            desc = (a.get("description") or "") + (a.get("display_name") or "")
            return "Wi-Fi Direct" in desc or "WiDirect" in desc

        hot = next((a for a in self.adapters if is_hot(a)), None)
        self.capture_adapter = hot or self.uplink
        return self.capture_adapter or {}
