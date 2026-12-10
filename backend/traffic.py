# -*- coding: utf-8 -*-
"""真实流量分析：从抓到的以太网帧里还原“谁（哪台设备）在访问什么（哪个服务）”。

只做元数据分析，不解密加密内容：

* DNS 报文        -> 设备查了什么域名
* TLS ClientHello -> SNI，就是它要连的域名（HTTPS 明文里的那一项）
* QUIC Initial    -> 同样含 SNI
* 明文 HTTP       -> 请求行、Host、User-Agent、Referer（只有 HTTP 才读正文）

输出一条条“会话”：设备(IP/MAC) -> 域名 -> 平台 -> 应用意图（刷短视频 / 看视频 /
聊天 / 游戏 …），带包数、字节数、首末时间和最近一次动作。

注意：这里只负责解释“发生了什么”，不负责断言“他在用这个 App”，
应用意图由域名到应用/类目的规则推断，并明确标注是推断。
"""

from __future__ import annotations

import collections
import ipaddress
import socket
import threading
import time

import dpi
from data import platforms

# ---------------------------------------------------------------------------
# 域名 -> 常见 App / 类目（用于“可能在干什么”）
# ---------------------------------------------------------------------------
APP_RULES = [
    # (匹配片段, App 名, 行为描述)
    ("douyin", "抖音", "刷短视频"),
    ("iesdouyin", "抖音", "刷短视频"),
    ("douyinpic", "抖音", "刷短视频"),
    ("douyinvod", "抖音", "看短视频"),
    ("zjcdn", "字节系", "看短视频/直播"),
    ("tiktok", "TikTok", "刷短视频"),
    ("amemv", "抖音", "刷短视频"),
    ("musical.ly", "抖音/TikTok", "刷短视频"),
    ("kuaishou", "快手", "刷短视频"),
    ("kwaicdn", "快手", "看短视频"),
    ("gifshow", "快手", "刷短视频"),
    ("xiaohongshu", "小红书", "刷图文/视频"),
    ("xhscdn", "小红书", "看图片/视频"),
    ("bilibili", "哔哩哔哩", "看视频/直播"),
    ("bilivideo", "哔哩哔哩", "看视频"),
    ("hdslb", "哔哩哔哩", "看视频/CDN"),
    ("iqiyi", "爱奇艺", "看视频"),
    ("qiyi", "爱奇艺", "看视频"),
    ("qq.com/video", "腾讯视频", "看视频"),
    ("v.qq.com", "腾讯视频", "看视频"),
    ("youku", "优酷", "看视频"),
    ("mgtv", "芒果 TV", "看视频"),
    ("youtube", "YouTube", "看视频"),
    ("googlevideo", "YouTube", "看视频"),
    ("ytimg", "YouTube", "看视频"),
    ("netflix", "Netflix", "看视频"),
    ("nflxvideo", "Netflix", "看视频"),
    ("weixin", "微信", "聊天/看公众号"),
    ("wechat", "微信", "聊天"),
    ("mmbiz", "微信", "看公众号文章"),
    ("wx.qq.com", "微信", "聊天"),
    ("snssdk", "字节系 SDK", "看内容/上报行为"),
    ("toutiao", "今日头条", "看资讯"),
    ("weibo", "微博", "刷微博"),
    ("zhihu", "知乎", "看问答"),
    ("qq.com", "腾讯", "聊天/游戏"),
    ("gtimg", "腾讯", "聊天/看图片"),
    ("qpic.cn", "腾讯", "看图片"),
    ("weixin.qq.com", "微信", "聊天"),
    ("taobao", "淘宝", "逛电商"),
    ("tmall", "天猫", "逛电商"),
    ("alicdn", "阿里 CDN", "看商品图"),
    ("jd.com", "京东", "逛电商"),
    ("360buyimg", "京东", "看商品图"),
    ("pinduoduo", "拼多多", "逛电商"),
    ("meituan", "美团", "点外卖/看团购"),
    ("dianping", "大众点评", "看店铺"),
    ("alipay", "支付宝", "支付/理财"),
    ("amap", "高德地图", "导航"),
    ("baidu.com", "百度", "搜索"),
    ("bdstatic", "百度", "搜索"),
    ("game", "游戏", "玩游戏"),
    ("qqgame", "QQ 游戏", "玩游戏"),
    ("netease", "网易", "看新闻/听歌/游戏"),
    ("126.net", "网易", "看新闻"),
    ("music.163", "网易云音乐", "听歌"),
    ("kuwo", "酷我音乐", "听歌"),
    ("kugou", "酷狗音乐", "听歌"),
    ("qqmusic", "QQ 音乐", "听歌"),
    ("spotify", "Spotify", "听歌"),
    ("steam", "Steam", "玩游戏/下载"),
    ("epicgames", "Epic", "玩游戏"),
    ("battle.net", "暴雪战网", "玩游戏"),
    ("mihoyo", "米哈游", "玩游戏"),
    ("garena", "Garena", "玩游戏"),
    ("nvidia", "NVIDIA", "游戏/驱动更新"),
    ("umeng", "友盟统计", "App 后台上报"),
    ("appsflyer", "AppsFlyer", "App 归因上报"),
    ("adjust.com", "Adjust", "App 归因上报"),
    ("getui", "个推", "推送"),
    ("jpush", "极光推送", "推送"),
    ("bugly", "Bugly", "崩溃上报"),
    ("doubleclick", "广告联盟", "加载广告"),
    ("googlesyndication", "广告联盟", "加载广告"),
    ("criteo", "Criteo", "加载广告"),
    ("applovin", "AppLovin", "加载广告"),
    ("unityads", "Unity Ads", "加载广告"),
    ("windowsupdate", "Windows 更新", "下载系统更新"),
    ("msftconnecttest", "Windows 网络探测", "检查网络"),
    ("apple.com", "Apple 服务", "系统服务"),
    ("icloud", "iCloud", "同步"),
    ("ntp", "时间同步", "校时"),
]

CATEGORY = {
    "刷短视频": "视频", "看短视频": "视频", "看视频": "视频", "看视频/CDN": "视频",
    "看视频/直播": "视频", "看短视频/直播": "视频", "看视频/直播 ": "视频",
    "听歌": "音乐", "聊天": "社交", "聊天/看公众号": "社交", "聊天/游戏": "社交",
    "刷微博": "社交", "看问答": "资讯", "看资讯": "资讯", "搜索": "搜索",
    "逛电商": "购物", "点外卖/看团购": "生活", "支付/理财": "支付",
    "玩游戏": "游戏", "玩游戏/下载": "游戏", "导航": "出行",
    "App 后台上报": "后台", "App 归因上报": "后台", "推送": "后台", "崩溃上报": "后台",
    "加载广告": "广告", "下载系统更新": "系统", "检查网络": "系统", "系统服务": "系统",
    "同步": "系统", "校时": "系统", "看商品图": "购物", "看图片": "社交",
    "看公众号文章": "社交", "刷图文/视频": "社交", "看视频/直播": "视频",
}


def guess_app(host: str) -> tuple:
    """域名 -> (App, 行为, 类目)。"""
    h = (host or "").lower()
    for frag, app, what in APP_RULES:
        if frag in h:
            return app, what, CATEGORY.get(what, "其他")
    plat = platforms.platform_for_host(h)
    if plat not in ("unknown",):
        return platforms.platform_name(plat), "访问 " + platforms.platform_name(plat), "其他"
    return "", "", "其他"


# ---------------------------------------------------------------------------
# 会话
# ---------------------------------------------------------------------------
class Flow:
    __slots__ = ("ip", "mac", "host", "platform", "app", "what", "category", "proto",
                 "first", "last", "packets", "bytes", "samples", "source")

    def __init__(self, ip, mac, host, platform, app, what, category, proto, ts):
        self.ip = ip
        self.mac = mac
        self.host = host
        self.platform = platform
        self.app = app
        self.what = what
        self.category = category
        self.proto = proto
        self.first = ts
        self.last = ts
        self.packets = 0
        self.bytes = 0
        self.samples = []      # 明文 HTTP 的请求行/头
        self.source = ""       # dns / sni / quic / http

    def key(self):
        return (self.ip, self.host)

    def as_dict(self):
        return {"ip": self.ip, "mac": self.mac, "host": self.host, "platform": self.platform,
                "app": self.app, "what": self.what, "category": self.category,
                "proto": self.proto, "first": self.first, "last": self.last,
                "packets": self.packets, "bytes": self.bytes,
                "samples": self.samples[-6:], "source": self.source}


class Analyzer:
    """把帧变成“设备 -> 域名 -> 应用”的统计。线程安全（抓包线程写，界面读）。"""

    def __init__(self, local_ips=(), station_networks=(), hotspot_prefix=""):
        self.lock = threading.RLock()
        self.flows = {}
        self.devices = {}          # ip -> {"mac": str, "hosts": {}, "packets": int, "bytes": int}
        self.local_ips = set(local_ips)
        # 热点网段（例如 192.168.137.0/24）：只有这里的地址才是「连上来的设备」
        self.station_networks = []
        for net in station_networks:
            try:
                self.station_networks.append(ipaddress.ip_network(net, strict=False))
            except ValueError:
                pass
        self.hotspot_prefix = hotspot_prefix
        self.dns_map = {}          # (设备 ip, 域名) -> {"ips": [...], "ts": 时间}
        self.ip_to_host = {}       # (设备 ip, 目的 ip) -> 域名
        self.packets = 0
        self.frames = 0
        self.dropped_unnamed = 0
        self.last_seen = {}
        self.plain_http = collections.deque(maxlen=200)
        self.timeline = collections.deque(maxlen=4000)
        self.started = time.time()

    # ------------------------------------------------------------------
    def is_station(self, ip: str) -> bool:
        if not ip or ip in self.local_ips:
            return False
        if ip.startswith(("224.", "239.", "255.", "127.", "fe80", "ff0")):
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if self.station_networks:
            # 只认热点网段内的地址
            return any(addr in net for net in self.station_networks)
        # 没有热点网段信息时：只要是私有地址，且不是本机，就当设备
        return addr.is_private

    def set_station_networks(self, networks) -> None:
        nets = []
        for net in networks:
            try:
                nets.append(ipaddress.ip_network(net, strict=False))
            except ValueError:
                pass
        with self.lock:
            self.station_networks = nets

    def _remember_dns(self, station: str, host: str, answers) -> None:
        for a in answers or []:
            ip = a.get("value")
            if ip:
                self.ip_to_host[(station, ip)] = host

    def feed(self, frame: bytes, ts: float | None = None) -> None:
        self.frames += 1
        ts = ts or time.time()
        d = dpi.dissect(frame)
        if d.get("l3") not in ("IPv4", "IPv6"):
            return
        src, dst = d.get("src_ip", ""), d.get("dst_ip", "")
        station = src if self.is_station(src) else (dst if self.is_station(dst) else "")
        if not station:
            return
        self.packets += 1
        self.last_seen[station] = ts
        mac = d.get("eth", {}).get("src") or d.get("eth", {}).get("dst") or ""
        # 局域网内 ARP 用来补 MAC
        if d.get("l3") == "ARP":
            arp = d.get("arp", {})
            if self.is_station(arp.get("sender_ip") or ""):
                self._device(arp["sender_ip"], arp.get("sender_mac") or "")["mac"] = arp.get("sender_mac") or ""
            return
        dev = self._device(station, mac)
        dev["packets"] += 1
        dev["bytes"] += len(frame)
        if src == station:
            dev["rx"] = dev.get("rx", 0) + len(frame)     # 设备上传
        else:
            dev["tx"] = dev.get("tx", 0) + len(frame)     # 设备下载

        proto = d.get("proto", "")
        host = ""
        source = ""
        if d.get("dns_answers"):
            self._remember_dns(station, d.get("dns_name", ""), d["dns_answers"])
        if d.get("dns_name"):
            host = d["dns_name"]
            source = "dns"
        if d.get("sni"):
            host = d["sni"]
            source = "sni"
        elif d.get("quic", {}).get("sni"):
            host = d["quic"]["sni"]
            source = "quic"
        if d.get("http", {}).get("host"):
            host = d["http"]["host"]
            source = "http"
        if not host:
            # 用“这台设备最近解析过的域名”反查目的 IP（TCP 握手、加密续传都能归位）
            peer = dst if src == station else src
            guess = self.ip_to_host.get((station, peer))
            if guess:
                host = guess
                source = "dns-cache"
        if not host:
            # 真的没有线索：算到“未识别”，不硬套平台
            self.dropped_unnamed += 1
            key = (station, "")
            flow = self.flows.get(key)
            if flow is None:
                flow = Flow(station, dev.get("mac", ""), "(未识别)", "unknown", "", "无法判断",
                            "未识别", proto, ts)
                flow.source = "none"
                self.flows[key] = flow
            flow.packets += 1
            flow.bytes += len(frame)
            flow.last = ts
            return

        app, what, cat = guess_app(host)
        plat = platforms.platform_for_host(host)
        key = (station, host)
        flow = self.flows.get(key)
        if flow is None:
            flow = Flow(station, dev.get("mac", ""), host, plat, app, what, cat, proto, ts)
            flow.source = source
            self.flows[key] = flow
        flow.packets += 1
        flow.bytes += len(frame)
        flow.last = ts
        flow.platform = plat
        if source == "http":
            line = d.get("http", {}).get("first_line", "")
            ua = d.get("http", {}).get("ua", "")
            sample = line + (("  |  UA: " + ua) if ua else "")
            if sample and sample not in flow.samples:
                flow.samples.append(sample)
            self.plain_http.append({"ts": ts, "ip": station, "host": host, "line": line,
                                    "ua": ua, "method": d["http"].get("method", ""),
                                    "path": d["http"].get("path", "")})
        dev["hosts"][host] = dev["hosts"].get(host, 0) + 1
        self.timeline.append({"ts": ts, "ip": station, "host": host, "proto": proto,
                              "platform": plat, "app": app, "what": what})

    # ------------------------------------------------------------------
    def _device(self, ip: str, mac: str = "") -> dict:
        dev = self.devices.get(ip)
        if dev is None:
            dev = {"ip": ip, "mac": mac, "hosts": {}, "packets": 0, "bytes": 0,
                   "rx": 0, "tx": 0, "first": time.time()}
            self.devices[ip] = dev
        if mac and not dev.get("mac"):
            dev["mac"] = mac
        return dev

    def add_device(self, ip: str, mac: str = "", name: str = "") -> dict:
        with self.lock:
            dev = self._device(ip, mac)
            if name:
                dev["name"] = name
            return dev

    # ------------------------------------------------------------------
    def snapshot(self, window: float = 90.0) -> dict:
        """返回界面需要的一份快照：设备列表 + 按设备聚合的会话。"""
        now = time.time()
        with self.lock:
            devices = []
            for ip, dev in self.devices.items():
                flows = [f for (fip, _h), f in self.flows.items() if fip == ip]
                recent = [f for f in flows if now - f.last <= window]
                cats = collections.Counter()
                apps = collections.Counter()
                for f in recent:
                    if f.category and f.category != "未识别":
                        cats[f.category] += f.bytes
                    if f.app:
                        apps[(f.app, f.what)] += f.bytes
                top_app = apps.most_common(1)[0][0] if apps else ("", "")
                devices.append({
                    "ip": ip,
                    "mac": resolve_mac(ip) or dev.get("mac", ""),
                    "name": dev.get("name", ""),
                    "packets": dev["packets"],
                    "bytes": dev["bytes"],
                    "last": self.last_seen.get(ip, 0),
                    "hosts": len(dev["hosts"]),
                    "top_app": top_app[0],
                    "top_what": top_app[1],
                    "categories": dict(cats),
                    "online": (now - self.last_seen.get(ip, 0)) < 60,
                })
            devices.sort(key=lambda d: d["last"], reverse=True)
            flows = sorted((f.as_dict() for f in self.flows.values()),
                           key=lambda f: f["last"], reverse=True)
            return {"devices": devices, "flows": flows[:400],
                    "frames": self.frames, "packets": self.packets,
                    "unnamed": self.dropped_unnamed, "now": now,
                    "plain_http": list(self.plain_http)[-60:],
                    "timeline": list(self.timeline)[-300:]}

    def device_flows(self, ip: str) -> list:
        with self.lock:
            out = [f.as_dict() for (fip, _h), f in self.flows.items() if fip == ip]
        out.sort(key=lambda f: f["bytes"], reverse=True)
        return out

    def summary_text(self, ip: str) -> str:
        """一句话概括某台设备最近在干什么（给窗口显示和人工判断用）。"""
        with self.lock:
            flows = [f for (fip, _h), f in self.flows.items()
                     if fip == ip and time.time() - f.last < 120]
        if not flows:
            return "最近 2 分钟没有可见的域名访问"
        cats = collections.Counter()
        apps = collections.Counter()
        for f in flows:
            if f.category and f.category not in ("未识别",):
                cats[f.category] += f.bytes
            if f.app:
                apps[f.app] += f.bytes
        parts = []
        if apps:
            top = apps.most_common(3)
            parts.append("主要在访问 " + "、".join("%s(%s)" % (a, _fmt(n)) for a, n in top))
        if cats:
            parts.append("类目 " + "、".join("%s %s" % (c, _fmt(n)) for c, n in cats.most_common(3)))
        top_hosts = sorted(flows, key=lambda f: f.bytes, reverse=True)[:5]
        parts.append("域名 " + "、".join(f.host for f in top_hosts))
        return "；".join(parts)


def _fmt(n) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%d%s" % (n, unit)) if unit == "B" else ("%.1f%s" % (n, unit))
        n /= 1024
    return "-"

def resolve_mac(ip: str) -> str:
    """用 ARP 表把设备 IP 反查成真实 MAC（热点网卡上抓到的源 MAC 常是虚拟网卡自己）。"""
    try:
        import subprocess
        out = subprocess.run(["arp", "-a", ip], capture_output=True, timeout=5,
                             creationflags=0x08000000).stdout.decode("gbk", "replace")
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == ip:
                mac = parts[1].upper().replace("-", ":")
                if mac != "FF:FF:FF:FF:FF:FF" and not mac.startswith("01:"):
                    return mac
    except Exception:
        pass
    return ""

    def platform_stats(self, window: float = 300.0) -> list:
        """全局平台分布：[{platform, bytes, packets}]，按流量倒序。"""
        now = time.time()
        agg = {}
        with self.lock:
            for (ip, host), f in self.flows.items():
                if now - f.last > window:
                    continue
                key = f.platform or "未识别"
                row = agg.setdefault(key, {"platform": key, "bytes": 0, "packets": 0})
                row["bytes"] += f.bytes
                row["packets"] += getattr(f, "packets", 0)
        rows = sorted(agg.values(), key=lambda r: r["bytes"], reverse=True)
        return rows
