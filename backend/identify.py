# -*- coding: utf-8 -*-
"""设备型号识别。

随机化 MAC 让厂商库失效（iOS/Android 默认「私有 Wi-Fi 地址」），
所以型号只能靠**可观测的行为指纹**推断，并如实标注置信度：

  1. 主机名：很多设备会广播自己的名字（iPhone / iPad / SUP-AL90 / Redmi…）
  2. UA 字符串：明文 HTTP 里带完整机型，如 iPhone15,3 / SM-S9180 / MI 13
  3. 访问模式：只连 apple.com/icloud.com → Apple；只连 google/gstatic → Android
  4. MAC 厂商：能用就用（有时含 Apple），但随机 MAC 查不到

输出 (型号文本, 置信度)：
  确定性(型号) > 较可能(推断的系统) > 未知
"""

from __future__ import annotations

import re

# 主机名/UA 里出现就基本能确定
HOST_RULES = [
    (re.compile(r"iphone", re.I), "iPhone"),
    (re.compile(r"ipad", re.I), "iPad"),
    (re.compile(r"ipod", re.I), "iPod"),
    (re.compile(r"macbook", re.I), "MacBook"),
    (re.compile(r"imac", re.I), "iMac"),
    (re.compile(r"apple-?tv", re.I), "Apple TV"),
    (re.compile(r"homepod", re.I), "HomePod"),
    (re.compile(r"watch", re.I), "Apple Watch"),
    (re.compile(r"redmi", re.I), "Redmi"),
    (re.compile(r"\bmi\s?1[0-9]\b", re.I), "小米"),
    (re.compile(r"honor", re.I), "荣耀"),
    (re.compile(r"huawei|p\d{2}pro|mate\s?\d", re.I), "华为"),
    (re.compile(r"oppo|findx|find x", re.I), "OPPO"),
    (re.compile(r"vivo|iqoo", re.I), "vivo"),
    (re.compile(r"oneplus", re.I), "一加"),
    (re.compile(r"realme", re.I), "realme"),
    (re.compile(r"sumsung|galaxy|sm-[a-z]\d", re.I), "三星"),
    (re.compile(r"pixel", re.I), "Pixel"),
    (re.compile(r"lenovo|thinkpad", re.I), "联想"),
    (re.compile(r"dell", re.I), "Dell"),
    (re.compile(r"hp-|hewlett", re.I), "HP"),
]

# 直连/访问的域名 → 系统
APPLE_HOSTS = re.compile(
    r"(apple\.com|icloud\.com|mzstatic\.com|apple-dns\.net|aaplimg\.com|"
    r"cdn-apple\.com|push\.apple\.com|apns)", re.I)
ANDROID_HOSTS = re.compile(
    r"(google|gstatic|android\.com|googlevideo|googleapis|ggpht|"
    r"play\.google|clients\.google|mtalk\.google)", re.I)
WIN_HOSTS = re.compile(
    r"(microsoft|windows|msftncsi|msftconnecttest|windowsupdate|bing\.com)", re.I)
HUAWEI_HOSTS = re.compile(r"(hicloud|huawei|huaweicloud)", re.I)
XIAOMI_HOSTS = re.compile(r"(xiaomi|miui|mipush|xmpush)", re.I)
SAMSUNG_HOSTS = re.compile(r"(samsung|samsungapps)", re.I)
OPPO_HOSTS = re.compile(r"(oppo|heytap|coloros)", re.I)
VIVO_HOSTS = re.compile(r"(vivo|iqoo)", re.I)

# Android 设备的 UA 特征
UA_ANDROID = re.compile(r"Android\s*([\d.]+)?", re.I)
UA_IPHONE = re.compile(r"iPhone OS ([\d_]+)", re.I)
UA_IPAD = re.compile(r"iPad; CPU OS ([\d_]+)", re.I)
UA_WINDOWS = re.compile(r"Windows NT ([\d.]+)", re.I)
UA_MAC = re.compile(r"Mac OS X ([\d_.]+)", re.I)
# UA 里带具体机型（Android 括号里第一段）
UA_MODEL = re.compile(r"Android[^;)]*;\s*([^;)]+?)\s*(?:Build|\))", re.I)


def _ver(s: str) -> str:
    return s.replace("_", ".") if s else ""


def from_hostname(host: str) -> tuple:
    """主机名 -> (型号, 置信度)"""
    if not host:
        return "", ""
    # WinRT 返回的是 "iPhone 192.168.137.166" 这种，把 IP 去掉
    name = re.sub(r"\b\d{1,3}(\.\d{1,3}){3}\b", "", host).strip()
    name = name.replace(",", " ").strip()
    if not name:
        return "", ""
    for pat, label in HOST_RULES:
        if pat.search(name):
            return label, "较可能"
    if re.match(r"^[A-Za-z0-9\-]+$", name):
        # 形如 "SUP-AL90"（某品牌型号）或 "DESKTOP-ABC123"
        if re.match(r"^DESKTOP-", name, re.I):
            return "Windows 电脑", "较可能"
        if len(name) >= 4:
            return name, "主机名"
    return "", ""


def from_ua(ua: str) -> tuple:
    """User-Agent -> (型号, 置信度)"""
    if not ua:
        return "", ""
    m = UA_IPHONE.search(ua)
    if m:
        return "iPhone (iOS %s)" % _ver(m.group(1)), "确定"
    m = UA_IPAD.search(ua)
    if m:
        return "iPad (iPadOS %s)" % _ver(m.group(1)), "确定"
    m = UA_ANDROID.search(ua)
    if m:
        ver = m.group(1) or ""
        mm = UA_MODEL.search(ua)
        if mm:
            model = mm.group(1).strip()
            # 去掉语言等噪声
            if model.lower() in ("wv", "mobile", "k", "u", "en-us"):
                model = ""
            if model:
                return "%s (Android %s)" % (model, ver), "确定"
        return "Android %s" % ver, "确定"
    m = UA_WINDOWS.search(ua)
    if m:
        return "Windows (NT %s)" % m.group(1), "确定"
    m = UA_MAC.search(ua)
    if m:
        return "Mac (macOS %s)" % _ver(m.group(1)), "确定"
    return "", ""


def from_domains(domains) -> tuple:
    """访问的域名集合 -> (系统/品牌, 置信度)"""
    if not domains:
        return "", ""
    text = " ".join(domains)
    scores = []
    for pat, label in (
        (APPLE_HOSTS, "Apple 设备"),
        (ANDROID_HOSTS, "Android 设备"),
        (WIN_HOSTS, "Windows 设备"),
        (HUAWEI_HOSTS, "华为设备"),
        (XIAOMI_HOSTS, "小米设备"),
        (SAMSUNG_HOSTS, "三星设备"),
        (OPPO_HOSTS, "OPPO 设备"),
        (VIVO_HOSTS, "vivo 设备"),
    ):
        hits = len(pat.findall(text))
        if hits:
            scores.append((hits, label))
    if not scores:
        return "", ""
    scores.sort(reverse=True)
    top_hits, top_label = scores[0]
    if top_hits < 2:
        return "", ""
    return top_label, "推断"


def identify(host_names, user_agents, domains, vendor: str = "") -> tuple:
    """综合判断设备型号。

    返回 (显示文本, 置信度)，例如：
        ("iPhone (iOS 18.1)", "确定")
        ("Redmi (Android 14)", "确定")
        ("SUP-AL90", "主机名")
        ("Apple 设备", "推断")
        ("未知", "")
    """
    # 1) UA 最可靠
    for ua in (user_agents or []):
        model, conf = from_ua(ua)
        if model:
            return model, conf
    # 2) 主机名
    for h in (host_names or []):
        model, conf = from_hostname(h)
        if model:
            return model, conf
    # 3) 行为推断
    model, conf = from_domains(domains)
    if model:
        if vendor:
            return "%s（%s）" % (model, vendor), conf
        return model, conf
    # 4) 厂商库（随机 MAC 时通常为空）
    if vendor:
        return vendor, "厂商"
    return "未知", ""

def is_random_mac(mac: str) -> bool:
    """本地管理位（第一个字节 bit1）为 1 说明是随机化 MAC（隐私地址）。"""
    try:
        first = int((mac or "").split(":")[0].split("-")[0], 16)
        return bool(first & 0x02)
    except (ValueError, IndexError):
        return False


def describe_mac(mac: str) -> str:
    """没有型号线索时，用 MAC 给出最诚实的描述。"""
    from data import oui
    vendor = oui.vendor_of(mac) if mac else None
    if vendor:
        return vendor if isinstance(vendor, str) else str(vendor)
    if is_random_mac(mac):
        return "随机 MAC（隐私地址）"
    return "未知"


def identify_with_mac(host_names, user_agents, domains, mac: str = "") -> tuple:
    """在 identify() 基础上，若都识别不出型号，用 MAC 兜底。"""
    model, conf = identify(host_names, user_agents, domains)
    if model and model != "未知":
        return model, conf
    return describe_mac(mac), "MAC"
