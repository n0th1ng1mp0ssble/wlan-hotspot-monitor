# -*- coding: utf-8 -*-
"""Platform catalogue: service hosts, CDN edges, trackers and SDK fingerprints.

Everything here is public knowledge (public DNS names, conventional HTTP
User-Agents and TLS ALPN values).  The simulator uses it to answer one
question: *this packet went to which platform?*
"""

from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# platforms
# ---------------------------------------------------------------------------
# id -> display name, category, colour (used by the GUI)
PLATFORMS = {
    "apple":        ("Apple",            "设备生态", "#8e8e93"),
    "microsoft":    ("Microsoft",        "设备生态", "#00a4ef"),
    "google":       ("Google",           "搜索/广告", "#4285f4"),
    "gstatic":      ("Google Static",    "CDN",      "#34a853"),
    "youtube":      ("YouTube",          "视频",     "#ff0000"),
    "googlevideo":  ("YouTube CDN",      "视频",     "#c00000"),
    "doubleclick":  ("DoubleClick",      "广告/追踪", "#f4b400"),
    "googletag":    ("Google 广告",       "广告/追踪", "#fbbc05"),
    "googleapis":   ("Google APIs",      "云服务",   "#1a73e8"),
    "facebook":     ("Meta / Facebook",  "社交",     "#1877f2"),
    "instagram":    ("Instagram",        "社交",     "#e1306c"),
    "whatsapp":     ("WhatsApp",         "社交",     "#25d366"),
    "tiktok":       ("TikTok",           "短视频",   "#fe2c55"),
    "netflix":      ("Netflix",          "视频",     "#e50914"),
    "spotify":      ("Spotify",          "音乐",     "#1db954"),
    "amazon":       ("Amazon",           "电商/云",  "#ff9900"),
    "aws":          ("AWS",              "云服务",   "#232f3e"),
    "cloudflare":   ("Cloudflare",       "CDN",      "#f38020"),
    "akamai":       ("Akamai",           "CDN",      "#009bde"),
    "fastly":       ("Fastly",           "CDN",      "#ff282d"),
    "tencent":      ("腾讯",             "社交/游戏", "#12b7f5"),
    "wechat":       ("微信",             "社交",     "#07c160"),
    "alibaba":      ("阿里巴巴",         "电商/云",  "#ff6a00"),
    "alipay":       ("支付宝",           "支付",     "#1677ff"),
    "baidu":        ("百度",             "搜索",     "#2932e1"),
    "bytedance":    ("字节跳动",         "短视频",   "#325ab4"),
    "douyin":       ("抖音",             "短视频",   "#000000"),
    "xiaomi":       ("小米",             "设备生态", "#ff6900"),
    "huawei":       ("华为",             "设备生态", "#cf0a2c"),
    "honor":        ("荣耀",             "设备生态", "#0a5cf5"),
    "oppo":         ("OPPO",             "设备生态", "#1a9e4b"),
    "vivo":         ("vivo",             "设备生态", "#415fff"),
    "netease":      ("网易",             "游戏/内容", "#e60012"),
    "bilibili":     ("哔哩哔哩",         "视频",     "#fb7299"),
    "iqiyi":        ("爱奇艺",           "视频",     "#00be06"),
    "kuaishou":     ("快手",             "短视频",   "#ff5000"),
    "jd":           ("京东",             "电商",     "#e1251b"),
    "meituan":      ("美团",             "生活服务", "#ffd100"),
    "meituan_ads":  ("美团联盟广告",     "广告/追踪", "#b8860b"),
    "xiaohongshu":  ("小红书",           "社区",     "#ff2442"),
    "weibo":        ("微博",             "社交",     "#e6162d"),
    "didi":         ("滴滴出行",         "生活服务", "#ff7d41"),
    "nvidia":       ("NVIDIA",           "游戏/驱动", "#76b900"),
    "steam":        ("Steam",            "游戏",     "#66c0f4"),
    "github":       ("GitHub",           "开发",     "#24292f"),
    "mozilla":      ("Mozilla",          "浏览器",   "#ff7139"),
    "umeng":        ("友盟",             "分析统计", "#3c8dbc"),
    "getui":        ("个推",             "推送",     "#2f6fed"),
    "jpush":        ("极光推送",         "推送",     "#e74c3c"),
    "growingio":    ("GrowingIO",        "分析统计", "#8e44ad"),
    "sensorsdata":  ("神策数据",         "分析统计", "#ff5a5f"),
    "appsflyer":    ("AppsFlyer",        "归因/追踪", "#16a085"),
    "adjust":       ("Adjust",           "归因/追踪", "#2c3e50"),
    "bugly":        ("腾讯 Bugly",       "崩溃统计", "#2e7d32"),
    "mixpanel":     ("Mixpanel",         "分析统计", "#7856ff"),
    "amplitude":    ("Amplitude",        "分析统计", "#1f77b4"),
    "admob":        ("AdMob",            "广告/追踪", "#ea4335"),
    "msft_ads":     ("Microsoft Ads",    "广告/追踪", "#0078d4"),
    "unity":        ("Unity Ads",        "广告/追踪", "#222c37"),
    "applovin":     ("AppLovin",         "广告/追踪", "#001f3f"),
    "vungle":       ("Liftoff/Vungle",   "广告/追踪", "#ff6600"),
    "safekiddo":    ("Safekiddo",        "广告/追踪", "#7f8c8d"),
    "criteo":       ("Criteo",           "广告/追踪", "#ff6600"),
    "taboola":      ("Taboola",          "广告/追踪", "#e74c3c"),
    "linkedin":     ("LinkedIn",         "社交",     "#0a66c2"),
    "twitter":      ("X / Twitter",      "社交",     "#000000"),
    "telegram":     ("Telegram",         "社交",     "#229ed9"),
    "discord":      ("Discord",          "社交",     "#5865f2"),
    "zwift":        ("Zwift",            "健康",     "#fc6719"),
    "tiendanube":   ("Tiendanube",       "电商",     "#39a3e3"),
    "drumee":       ("Drumee",           "协作",     "#6d4c41"),
    "ntp":          ("NTP 时间",         "基础服务", "#607d8b"),
    "ntp_cn":       ("国家授时中心",     "基础服务", "#455a64"),
    "captive":      ("Captive Portal 探测", "基础服务", "#9e9e9e"),
    "local":        ("本机/局域网",      "本地",     "#78909c"),
    "unknown":      ("未知平台",         "未知",     "#555555"),
}

PLATFORM_GROUP = {k: v[1] for k, v in PLATFORMS.items()}
AD_CATEGORIES = {"广告/追踪", "分析统计", "推送", "归因/追踪", "崩溃统计"}

# ---------------------------------------------------------------------------
# host rule table
# ---------------------------------------------------------------------------
# (regex on hostname, platform).  First match wins: order matters.
HOST_RULES = [
    # --- captive portal probes -------------------------------------------
    (r"generate_204|gen_204|connectivitycheck\.gstatic|clients3\.google", "captive"),
    (r"captive\.apple\.com|www\.apple\.com/library/test", "captive"),
    (r"connectivitycheck\.plataro|nmcheck\.gnome|detectportal\.firefox", "captive"),
    (r"msftconnecttest|msftncsi|dns\.msftncsi", "captive"),
    (r"www\.qualcomm\.com/generate_204|connectivitycheck\.qualcomm", "captive"),
    # --- google family ---------------------------------------------------
    (r"(^|\.)googlevideo\.com$|(^|\.)ytimg\.com$|(^|\.)youtube\.com$|(^|\.)youtu\.be$", "youtube"),
    (r"(^|\.)youtubei\.com$|(^|\.)yt3\.ggpht\.com$|(^|\.)ggpht\.com$", "youtube"),
    (r"(^|\.)gstatic\.com$|(^|\.)googleusercontent\.com$|(^|\.)google\.com\.cn$", "gstatic"),
    (r"(^|\.)doubleclick\.net$|(^|\.)googlesyndication\.com$|(^|\.)googleadservices\.com$", "doubleclick"),
    (r"(^|\.)googletagmanager\.com$|(^|\.)googletagservices\.com$|(^|\.)2mdn\.net$", "googletag"),
    (r"(^|\.)googleapis\.com$|(^|\.)gvt1\.com$|(^|\.)gvt2\.com$", "googleapis"),
    (r"(^|\.)google\.com$|(^|\.)google\.cn$", "google"),
    # --- meta -------------------------------------------------------------
    (r"(^|\.)facebook\.com$|(^|\.)fbcdn\.net$|(^|\.)fb\.com$|(^|\.)fbsbx\.com$", "facebook"),
    (r"(^|\.)instagram\.com$|(^|\.)cdninstagram\.com$", "instagram"),
    (r"(^|\.)whatsapp\.(com|net)$|(^|\.)wa\.me$", "whatsapp"),
    (r"(^|\.)graph\.facebook\.com$", "facebook"),
    # --- microsoft --------------------------------------------------------
    (r"(^|\.)windowsupdate\.com$|(^|\.)windows\.com$|(^|\.)microsoft\.com$|(^|\.)msftncsi\.com$", "microsoft"),
    (r"(^|\.)live\.com$|(^|\.)office\.net$|(^|\.)office365\.com$|(^|\.)outlook\.com$", "microsoft"),
    (r"(^|\.)bing\.com$|(^|\.)msftconnecttest\.com$", "microsoft"),
    (r"(^|\.)msads\.net$|(^|\.)clarity\.ms$", "msft_ads"),
    (r"(^|\.)xboxlive\.com$|(^|\.)xbox\.com$", "microsoft"),
    # --- apple ------------------------------------------------------------
    (r"(^|\.)apple\.com$|(^|\.)icloud\.com$|(^|\.)mzstatic\.com$|(^|\.)cdn-apple\.com$", "apple"),
    (r"(^|\.)itunes\.apple\.com$|(^|\.)apps\.apple\.com$|(^|\.)mesu\.apple\.com$", "apple"),
    # --- video / music ----------------------------------------------------
    (r"(^|\.)nflxvideo\.net$|(^|\.)netflix\.com$|(^|\.)nflximg\.net$", "netflix"),
    (r"(^|\.)spotify\.com$|(^|\.)scdn\.co$", "spotify"),
    (r"(^|\.)tiktokcdn\.com$|(^|\.)tiktok\.com$|(^|\.)ttwstatic\.com$", "tiktok"),
    (r"(^|\.)bilibili\.com$|(^|\.)hdslb\.com$|(^|\.)biliapi\.net$", "bilibili"),
    (r"(^|\.)iqiyi\.com$|(^|\.)qycdn\.com$|(^|\.)iqiyi\.com\.cn$", "iqiyi"),
    (r"(^|\.)kuaishou\.com$|(^|\.)gifshow\.com$|(^|\.)kwaicdn\.com$", "kuaishou"),
    # --- commerce / cloud -------------------------------------------------
    (r"(^|\.)amazonaws\.com$|(^|\.)aws\.amazon\.com$|(^|\.)cloudfront\.net$", "aws"),
    (r"(^|\.)amazon\.(com|cn|co\.uk|de|jp|net)$|(^|\.)media-amazon\.com$", "amazon"),
    (r"(^|\.)cloudflare\.com$|(^|\.)cloudflare-dns\.com$|(^|\.)cdnjs\.cloudflare\.com$", "cloudflare"),
    (r"(^|\.)akamaihd\.net$|(^|\.)akamaized\.net$|(^|\.)akamai\.net$|(^|\.)edgekey\.net$", "akamai"),
    (r"(^|\.)fastly\.net$|(^|\.)fastlylb\.net$|(^|\.)githubassets\.com$", "github"),
    (r"(^|\.)github\.com$|(^|\.)githubusercontent\.com$|(^|\.)github\.io$", "github"),
    # --- china big tech ---------------------------------------------------
    (r"(^|\.)qq\.com$|(^|\.)gtimg\.(com|cn)$|(^|\.)tencent\.com$|(^|\.)myqcloud\.com$", "tencent"),
    (r"(^|\.)weixin\.qq\.com$|(^|\.)wx\.qq\.com$|(^|\.)wechat\.com$|(^|\.)servicewechat\.com$", "wechat"),
    (r"(^|\.)bugly\.qq\.com$|(^|\.)bugly\.(com|cn)$", "bugly"),
    (r"(^|\.)taobao\.com$|(^|\.)tmall\.com$|(^|\.)alicdn\.com$|(^|\.)aliyun\.com$|(^|\.)alibaba\.com$", "alibaba"),
    (r"(^|\.)alipay\.com$|(^|\.)alipayobjects\.com$", "alipay"),
    (r"(^|\.)baidu\.com$|(^|\.)bdstatic\.com$|(^|\.)bdimg\.com$", "baidu"),
    (r"(^|\.)bytedance\.com$|(^|\.)snssdk\.com$|(^|\.)toutiao\.com$|(^|\.)zjcdn\.com$", "bytedance"),
    (r"(^|\.)douyin\.com$|(^|\.)douyincdn\.com$|(^|\.)iesdouyin\.com$", "douyin"),
    (r"(^|\.)xiaomi\.com$|(^|\.)miui\.com$|(^|\.)mi\.com$|(^|\.)miui\.net$", "xiaomi"),
    (r"(^|\.)huawei\.com$|(^|\.)hicloud\.com$|(^|\.)dbankcdn\.com$|(^|\.)hwccpc\.com$", "huawei"),
    (r"(^|\.)honor\.com$|(^|\.)hihonor\.com$", "honor"),
    (r"(^|\.)oppo\.com$|(^|\.)heytap\.com$|(^|\.)oppomobile\.com$", "oppo"),
    (r"(^|\.)vivo\.com\.cn$|(^|\.)vivoglobal\.com$|(^|\.)vivo\.com$", "vivo"),
    (r"(^|\.)netease\.com$|(^|\.)126\.net$|(^|\.)163\.com$|(^|\.)127\.net$", "netease"),
    (r"(^|\.)jd\.com$|(^|\.)360buyimg\.com$|(^|\.)jd\.hk$", "jd"),
    (r"(^|\.)meituan\.net$|(^|\.)meituan\.com$|(^|\.)dianping\.com$|(^|\.)sankuai\.com$", "meituan"),
    (r"(^|\.)xiaohongshu\.com$|(^|\.)xhscdn\.com$|(^|\.)xhs\.cn$", "xiaohongshu"),
    (r"(^|\.)weibo\.(com|cn)$|(^|\.)sinaimg\.cn$|(^|\.)weibocdn\.com$", "weibo"),
    (r"(^|\.)xiaojukeji\.com$|(^|\.)didiglobal\.com$", "didi"),
    (r"(^|\.)nvidia\.com$|(^|\.)nvidiagrid\.net$|(^|\.)geforce\.com$", "nvidia"),
    (r"(^|\.)steampowered\.com$|(^|\.)steamstatic\.com$|(^|\.)steamcontent\.com$|(^|\.)valve\.net$", "steam"),
    (r"(^|\.)mozilla\.(org|com|net)$", "mozilla"),
    (r"(^|\.)linkedin\.com$|(^|\.)licdn\.com$", "linkedin"),
    (r"(^|\.)twitter\.com$|(^|\.)x\.com$|(^|\.)twimg\.com$", "twitter"),
    (r"(^|\.)telegram\.org$|(^|\.)t\.me$|(^|\.)tdesktop\.com$", "telegram"),
    (r"(^|\.)discord(app)?\.(com|gg)$", "discord"),
    # --- analytics / ads --------------------------------------------------
    (r"(^|\.)umeng\.com$|(^|\.)umengcloud\.com$|(^|\.)umengln\.com$|(^|\.)alogs\.umeng\.com$", "umeng"),
    (r"(^|\.)getui\.com$|(^|\.)igexin\.com$|(^|\.)getui\.net$", "getui"),
    (r"(^|\.)jpush\.cn$|(^|\.)jiguang\.cn$|(^|\.)jpush\.io$", "jpush"),
    (r"(^|\.)growingio\.com$", "growingio"),
    (r"(^|\.)sensorsdata\.(cn|com)$|(^|\.)sa\.com$", "sensorsdata"),
    (r"(^|\.)appsflyer\.com$|(^|\.)appsflyersdk\.com$", "appsflyer"),
    (r"(^|\.)adjust\.com$|(^|\.)adjust\.io$", "adjust"),
    (r"(^|\.)mixpanel\.com$", "mixpanel"),
    (r"(^|\.)amplitude\.com$", "amplitude"),
    (r"(^|\.)admob\.com$|(^|\.)googleads\.g\.doubleclick\.net$", "admob"),
    (r"(^|\.)unityads\.unity3d\.com$|(^|\.)unityads\.com$", "unity"),
    (r"(^|\.)applovin\.com$|(^|\.)applvn\.com$", "applovin"),
    (r"(^|\.)vungle\.com$|(^|\.)liftoff\.io$", "vungle"),
    (r"(^|\.)safekiddo\.com$|(^|\.)safekiddo\.net$", "safekiddo"),
    (r"(^|\.)criteo\.(com|net)$", "criteo"),
    (r"(^|\.)taboola\.com$", "taboola"),
    (r"(^|\.)zwift\.com$", "zwift"),
    (r"(^|\.)tiendanube\.com$|(^|\.)mitiendanube\.com$", "tiendanube"),
    (r"(^|\.)drumee\.(com|net)$", "drumee"),
    (r"(^|\.)ntp\.org$|(^|\.)pool\.ntp\.org$|(^|\.)time\.apple\.com$|(^|\.)time\.windows\.com$", "ntp"),
    (r"(^|\.)ntsc\.ac\.cn$|(^|\.)cn\.pool\.ntp\.org$|(^|\.)ntp\.aliyun\.com$", "ntp_cn"),
]

_HOST_RE = [(re.compile(p, re.I), plat) for p, plat in HOST_RULES]

# Hosts that only ever ship ad/SDK traffic - used when a rule is generic.
# ---------------------------------------------------------------------------
# TLS SNI / QUIC server-name extraction
# ---------------------------------------------------------------------------
ALPN_LABEL = {
    "h2": "HTTP/2",
    "http/1.1": "HTTP/1.1",
    "h3": "HTTP/3",
    "h3-29": "HTTP/3 draft",
    "h3-32": "HTTP/3 draft",
    "hq-interop": "HTTP/0.9",
    "dot": "DNS-over-TLS",
}

# TLS 1.3 / 1.2 cipher suite ids worth naming in the packet view.
CIPHERS = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xc02f: "ECDHE-RSA-AES128-GCM-SHA256",
    0xc030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xc02b: "ECDHE-ECDSA-AES128-GCM-SHA256",
    0xc02c: "ECDHE-ECDSA-AES256-GCM-SHA384",
    0xcca8: "ECDHE-RSA-CHACHA20-POLY1305",
    0xcca9: "ECDHE-ECDSA-CHACHA20-POLY1305",
}

TLS_GREASE = {0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
              0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa}

# ---------------------------------------------------------------------------
# HTTP User-Agent catalogue -> (os family, device kind, browser/app)
# ---------------------------------------------------------------------------
USER_AGENTS = [
    ("iPhone", "iOS", "iPhone",
     "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5_1 like Mac OS X) AppleWebKit/605.1.15 "
     "(KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"),
    ("iPad", "iPadOS", "iPad",
     "Mozilla/5.0 (iPad; CPU OS 16_6 like Mac OS X) AppleWebKit/605.1.15 "
     "(KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1"),
    ("Pixel", "Android", "Pixel 8",
     "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) "
     "Chrome/126.0.6478.122 Mobile Safari/537.36"),
    ("MI 14", "Android/HyperOS", "Xiaomi 14",
     "Mozilla/5.0 (Linux; Android 14; 23127PN0CC Build/UKQ1.231003.002) AppleWebKit/537.36 "
     "(KHTML, like Gecko) Chrome/122.0.6261.119 Mobile Safari/537.36 XiaoMi/MiuiBrowser/17.4.20"),
    ("HUAWEI Mate 60", "HarmonyOS", "HUAWEI Mate 60",
     "Mozilla/5.0 (Linux; Android 12; ALN-AL00 Build/HUAWEIALN-AL00) AppleWebKit/537.36 "
     "(KHTML, like Gecko) Chrome/99.0.4844.88 Mobile Safari/537.36 HuaweiBrowser/14.0.3.312"),
    ("Windows 11", "Windows", "PC",
     "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
     "Chrome/126.0.0.0 Safari/537.36 Edg/126.0.2592.87"),
    ("MacBook", "macOS", "PC",
     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
     "(KHTML, like Gecko) Version/17.5 Safari/605.1.15"),
    ("WeChat", "iOS/Android", "手机",
     "Mozilla/5.0 (Linux; Android 14; V2309A) AppleWebKit/537.36 (KHTML, like Gecko) "
     "Version/4.0 Chrome/107.0.5304.141 Mobile Safari/537.36 MicroMessenger/8.0.49.2600(0x2800313B) "
     "WeChat/arm64 Weixin NetType/WIFI Language/zh_CN ABI/arm64"),
    ("Redmi Note", "Android/HyperOS", "Redmi Note 13",
     "Mozilla/5.0 (Linux; Android 14; 23049RAD8C) AppleWebKit/537.36 (KHTML, like Gecko) "
     "Version/4.0 Chrome/118.0.5993.80 Mobile Safari/537.36"),
    ("Galaxy S24", "Android", "Galaxy S24",
     "Mozilla/5.0 (Linux; Android 14; SM-S9210) AppleWebKit/537.36 (KHTML, like Gecko) "
     "SamsungBrowser/25.0 Chrome/121.0.6167.164 Mobile Safari/537.36"),
    ("Honor Magic", "MagicOS", "Honor Magic6",
     "Mozilla/5.0 (Linux; Android 14; BVL-AN00) AppleWebKit/537.36 (KHTML, like Gecko) "
     "Chrome/119.0.6045.193 Mobile Safari/537.36"),
    ("Nintendo Switch", "HorizonOS", "Switch",
     "Mozilla/5.0 (Nintendo Switch; WifiWebAuthApplet) AppleWebKit/606.4 (KHTML, like Gecko) "
     "NF/6.0.1.15.4 NintendoBrowser/5.1.0.20393"),
]

# ---------------------------------------------------------------------------
# helper functions
# ---------------------------------------------------------------------------

def platform_for_host(host: str):
    """Map a fully qualified hostname to a platform id."""
    if not host:
        return "unknown"
    host = host.strip().lower().rstrip(".")
    for rx, plat in _HOST_RE:
        if rx.search(host):
            return plat
    # generic CDN hostnames
    if "cdn" in host or host.count(".") >= 3 and re.match(r"^[a-z0-9]{6,}\.", host):
        return "cloudflare" if "cloudflare" in host else "akamai"
    return "unknown"


def platform_name(pid: str) -> str:
    return PLATFORMS.get(pid, PLATFORMS["unknown"])[0]


def platform_group(pid: str) -> str:
    return PLATFORMS.get(pid, PLATFORMS["unknown"])[1]


def platform_color(pid: str) -> str:
    return PLATFORMS.get(pid, PLATFORMS["unknown"])[2]


def is_ad(pid: str) -> bool:
    return platform_group(pid) in AD_CATEGORIES


def ua_profile(ua: str):
    """Return (os_family, device_kind) guessed from a User-Agent string."""
    if not ua:
        return ("", "")
    u = ua.lower()
    if "iphone" in u or "ipad" in u or "ios" in u:
        return ("iOS", "iPhone" if "iphone" in u else "iPad")
    if "macintosh" in u or "mac os x" in u:
        return ("macOS", "PC")
    if "windows" in u:
        return ("Windows", "PC")
    if "harmonyos" in u or "huaweibrowser" in u:
        return ("HarmonyOS", "手机")
    if "android" in u:
        return ("Android", "手机")
    return ("", "")
