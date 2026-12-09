# -*- coding: utf-8 -*-
"""Knowledge base that drives the traffic simulator.

Two parts:

1. ``PROFILES`` - one entry per OS / device family.  A profile decides which
   hosts a device talks to, which SDKs are embedded in its apps, and what the
   DeviceInfo (DHCP / mDNS / User-Agent) of the device looks like.
2. ``HOSTS`` - the concrete services.  A host is a *story*: the DNS query that
   resolves it, the address family it lives in, and the TLS / HTTP / QUIC
   exchange that follows.  Payload bytes live in ``synth`` and are derived from
   these records, so the packet view is always consistent with the service.

``PLATFORM_POOLS`` expands the ad / analytics platforms into plausible host
names so the tracker picture is not one host per vendor.
"""

from __future__ import annotations

import ipaddress

# ---------------------------------------------------------------------------
# host records
# ---------------------------------------------------------------------------
# kind:
#   "portal"  - browser first visit, gets redirected to the evidence portal
#   "dns"     - plain DNS query / response (UDP 53)
#   "dot"     - DNS over TLS (TCP 853)
#   "tls"     - TCP 443 + TLS ClientHello (SNI visible) + inner HTTP/2 GET
#   "quic"    - UDP 443 QUIC Initial (SNI inside the QUIC CRYPTO frame)
#   "http"    - plain TCP 80 HTTP/1.1 GET + 200 OK
#   "ntp"     - UDP 123 SNTP
#   "browse"  - browser HTTPS navigation, behaves like "tls" but heavier
HOSTS = {
    # ---------------------------------------------------------------- captive
    "connectivitycheck.gstatic.com": dict(plat="captive", ips=["142.250.66.110"], ttl=240, kind="dns"),
    "www.google.com": dict(plat="google", ips=["142.250.70.196", "2404:6800:4003:c00::64"], ttl=300, kind="portal"),
    "captive.apple.com": dict(plat="captive", ips=["17.253.53.210"], ttl=240, kind="dns"),
    "www.apple.com": dict(plat="apple", ips=["17.253.85.202"], ttl=300, kind="portal"),
    "www.msftconnecttest.com": dict(plat="captive", ips=["13.107.4.52"], ttl=240, kind="dns"),
    "www.msn.com": dict(plat="ms", ips=["13.107.42.14"], ttl=300, kind="portal"),
    "connectivitycheck.plataro.com": dict(plat="captive", ips=["104.16.132.229"], ttl=240, kind="dns"),
    # ---------------------------------------------------------------- google
    "www.gstatic.com": dict(plat="gstatic", ips=["142.250.71.99"], ttl=300, kind="tls"),
    "fonts.gstatic.com": dict(plat="gstatic", ips=["142.250.196.227"], ttl=3600, kind="tls"),
    "ssl.gstatic.com": dict(plat="gstatic", ips=["142.250.71.99"], ttl=600, kind="tls"),
    "play.googleapis.com": dict(plat="googleapis", ips=["142.250.196.98"], ttl=300, kind="tls"),
    "firebaselogging.googleapis.com": dict(plat="googleapis", ips=["142.250.4.95"], ttl=300, kind="tls"),
    "accounts.google.com": dict(plat="google", ips=["142.250.66.109"], ttl=300, kind="tls"),
    "www.google-analytics.com": dict(plat="doubleclick", ips=["142.250.71.78"], ttl=60, kind="tls"),
    "pagead2.googlesyndication.com": dict(plat="doubleclick", ips=["142.250.71.162"], ttl=120, kind="tls"),
    "googleads.g.doubleclick.net": dict(plat="admob", ips=["142.250.4.155"], ttl=120, kind="quic"),
    "ssl.gstatic.com": dict(plat="gstatic", ips=["142.250.71.99"], ttl=600, kind="tls"),
    "www.googletagmanager.com": dict(plat="googletag", ips=["142.250.71.238"], ttl=300, kind="tls"),
    "www.youtube.com": dict(plat="youtube", ips=["142.250.4.190"], ttl=300, kind="tls"),
    "i.ytimg.com": dict(plat="youtube", ips=["142.250.4.119"], ttl=300, kind="quic"),
    "rr3---sn-npoe7nes.googlevideo.com": dict(plat="youtube", ips=["142.250.204.88"], ttl=300, kind="quic"),
    "redirector.gvt1.com": dict(plat="googleapis", ips=["142.250.4.119"], ttl=60, kind="quic"),
    "update.googleapis.com": dict(plat="googleapis", ips=["142.250.196.99"], ttl=300, kind="tls"),
    # ---------------------------------------------------------------- apple
    "gateway.icloud.com": dict(plat="apple", ips=["17.248.146.35"], ttl=300, kind="tls"),
    "mesu.apple.com": dict(plat="apple", ips=["17.253.63.203"], ttl=600, kind="tls"),
    "gsp-ssl.ls.apple.com": dict(plat="apple", ips=["17.253.63.217"], ttl=300, kind="quic"),
    "courier.push.apple.com": dict(plat="apple", ips=["17.188.168.78"], ttl=300, kind="tls"),
    "api-glb-sgpa.smoot.apple.com": dict(plat="apple", ips=["17.248.209.60"], ttl=60, kind="tls"),
    "weather-data.apple.com": dict(plat="apple", ips=["17.253.85.212"], ttl=600, kind="tls"),
    "iosapps.itunes.apple.com": dict(plat="apple", ips=["17.253.144.10"], ttl=300, kind="tls"),
    # ---------------------------------------------------------------- microsoft
    "www.microsoft.com": dict(plat="microsoft", ips=["23.45.62.140"], ttl=300, kind="tls"),
    "settings-win.data.microsoft.com": dict(plat="microsoft", ips=["20.40.39.113"], ttl=300, kind="tls"),
    "v10.events.data.microsoft.com": dict(plat="microsoft", ips=["20.44.10.210"], ttl=300, kind="tls"),
    "login.live.com": dict(plat="microsoft", ips=["40.126.30.66"], ttl=300, kind="tls"),
    "edge.microsoft.com": dict(plat="microsoft", ips=["13.107.21.98"], ttl=300, kind="tls"),
    "windowsupdate.microsoft.com": dict(plat="microsoft", ips=["13.107.42.14"], ttl=300, kind="tls"),
    "bing.com": dict(plat="microsoft", ips=["13.107.21.200"], ttl=300, kind="tls"),
    "c.bing.com": dict(plat="msft_ads", ips=["13.107.253.71"], ttl=120, kind="tls"),
    "bat.bing.com": dict(plat="msft_ads", ips=["13.107.253.10"], ttl=120, kind="tls"),
    # ---------------------------------------------------------------- meta
    "graph.facebook.com": dict(plat="facebook", ips=["157.240.22.17"], ttl=120, kind="tls"),
    "www.facebook.com": dict(plat="facebook", ips=["157.240.7.35"], ttl=300, kind="tls"),
    "connect.facebook.net": dict(plat="facebook", ips=["157.240.22.19"], ttl=300, kind="tls"),
    "video.xx.fbcdn.net": dict(plat="facebook", ips=["157.240.2.40"], ttl=60, kind="quic"),
    "i.instagram.com": dict(plat="instagram", ips=["157.240.7.63"], ttl=120, kind="quic"),
    "scontent-sin6-2.cdninstagram.com": dict(plat="instagram", ips=["157.240.3.63"], ttl=60, kind="quic"),
    "g.whatsapp.net": dict(plat="whatsapp", ips=["3.33.221.192"], ttl=300, kind="tls"),
    "media-sin2-1.cdn.whatsapp.net": dict(plat="whatsapp", ips=["57.155.32.10"], ttl=300, kind="tls"),
    # ---------------------------------------------------------------- video
    "occ-0-6-1.1.nflxso.net": dict(plat="netflix", ips=["45.57.77.10"], ttl=60, kind="quic"),
    "www.netflix.com": dict(plat="netflix", ips=["52.45.21.7"], ttl=60, kind="tls"),
    "spclient.wg.spotify.com": dict(plat="spotify", ips=["35.186.224.25"], ttl=60, kind="tls"),
    "audio4-ak-spotify-com.akamaized.net": dict(plat="akamai", ips=["104.100.151.36"], ttl=300, kind="quic"),
    "v16-webapp-prime.tiktok.com": dict(plat="tiktok", ips=["23.36.69.154"], ttl=60, kind="quic"),
    "mon.tiktokv.com": dict(plat="tiktok", ips=["23.36.69.158"], ttl=60, kind="tls"),
    "upos-sz-mirrorcos.bilivideo.com": dict(plat="bilibili", ips=["125.39.131.43"], ttl=60, kind="quic"),
    "data.bilibili.com": dict(plat="bilibili", ips=["119.3.70.188"], ttl=60, kind="tls"),
    "cache.video.iqiyi.com": dict(plat="iqiyi", ips=["123.125.108.16"], ttl=120, kind="quic"),
    "v1.kwaicdn.com": dict(plat="kuaishou", ips=["106.11.6.10"], ttl=60, kind="quic"),
    # ---------------------------------------------------------------- commerce / cloud
    "www.amazon.com": dict(plat="amazon", ips=["205.251.242.103"], ttl=60, kind="tls"),
    "m.media-amazon.com": dict(plat="amazon", ips=["52.84.150.39"], ttl=60, kind="quic"),
    "api.amazon.com": dict(plat="amazon", ips=["52.94.236.98"], ttl=60, kind="tls"),
    "d1.awsstatic.com": dict(plat="aws", ips=["52.84.12.66"], ttl=60, kind="quic"),
    "cloudflare-dns.com": dict(plat="cloudflare", ips=["104.16.248.249", "2606:4700::6810:f8f9"], ttl=300, kind="quic"),
    "challenges.cloudflare.com": dict(plat="cloudflare", ips=["104.16.248.249"], ttl=60, kind="tls"),
    "e1234.dscb.akamaiedge.net": dict(plat="akamai", ips=["23.62.98.14"], ttl=60, kind="quic"),
    "cachefly.fastly.net": dict(plat="fastly", ips=["151.101.1.57"], ttl=60, kind="quic"),
    # ---------------------------------------------------------------- china
    "vweixinf.tc.qq.com": dict(plat="wechat", ips=["183.3.225.10"], ttl=120, kind="quic"),
    "short.weixin.qq.com": dict(plat="wechat", ips=["183.3.225.42"], ttl=120, kind="tls"),
    "mmbiz.qpic.cn": dict(plat="wechat", ips=["101.226.212.10"], ttl=300, kind="tls"),
    "szextshort.weixin.qq.com": dict(plat="wechat", ips=["101.32.104.10"], ttl=120, kind="tls"),
    "qm.qq.com": dict(plat="tencent", ips=["203.205.254.77"], ttl=120, kind="tls"),
    "pingfore.qq.com": dict(plat="tencent", ips=["203.205.136.154"], ttl=60, kind="tls"),
    "android.bugly.qq.com": dict(plat="bugly", ips=["119.29.247.10"], ttl=300, kind="tls"),
    "api.taobao.com": dict(plat="alibaba", ips=["106.11.33.10"], ttl=60, kind="tls"),
    "h5api.m.taobao.com": dict(plat="alibaba", ips=["203.119.169.60"], ttl=60, kind="tls"),
    "gw.alicdn.com": dict(plat="alibaba", ips=["106.11.87.10"], ttl=60, kind="quic"),
    "appacs.alipay.com": dict(plat="alipay", ips=["110.75.128.10"], ttl=60, kind="tls"),
    "mdap.alipay.com": dict(plat="alipay", ips=["110.75.128.12"], ttl=60, kind="tls"),
    "www.baidu.com": dict(plat="baidu", ips=["110.242.68.66"], ttl=300, kind="tls"),
    "m.baidu.com": dict(plat="baidu", ips=["110.242.68.66"], ttl=300, kind="quic"),
    "eclick.baidu.com": dict(plat="baidu", ips=["180.101.49.10"], ttl=60, kind="tls"),
    "api.tiktokv.com": dict(plat="bytedance", ips=["161.117.96.161"], ttl=60, kind="tls"),
    "log.snssdk.com": dict(plat="bytedance", ips=["111.13.141.10"], ttl=60, kind="tls"),
    "mon.snssdk.com": dict(plat="bytedance", ips=["111.13.141.12"], ttl=60, kind="tls"),
    "aweme.snssdk.com": dict(plat="douyin", ips=["161.117.96.161"], ttl=60, kind="tls"),
    "v5-dy-o-abtest.zjcdn.com": dict(plat="douyin", ips=["111.13.141.20"], ttl=60, kind="quic"),
    "api.io.mi.com": dict(plat="xiaomi", ips=["82.156.32.10"], ttl=60, kind="tls"),
    "tracking.miui.com": dict(plat="xiaomi", ips=["39.156.81.10"], ttl=60, kind="tls"),
    "metric.data.miui.com": dict(plat="xiaomi", ips=["39.156.81.12"], ttl=60, kind="tls"),
    "metrics1.data.hicloud.com": dict(plat="huawei", ips=["117.78.24.10"], ttl=60, kind="tls"),
    "query.hicloud.com": dict(plat="huawei", ips=["117.78.24.12"], ttl=60, kind="tls"),
    "hispaceapp.huawei.com": dict(plat="huawei", ips=["117.78.24.14"], ttl=60, kind="tls"),
    "metrics.data.honor.com": dict(plat="honor", ips=["39.134.10.10"], ttl=60, kind="tls"),
    "iopen.cdo.heytap.com": dict(plat="oppo", ips=["180.163.32.10"], ttl=60, kind="tls"),
    "ads.heytapmobi.com": dict(plat="oppo", ips=["180.163.32.12"], ttl=60, kind="tls"),
    "c.app.oppomobile.com": dict(plat="oppo", ips=["180.163.32.14"], ttl=60, kind="tls"),
    "api.vivo.com.cn": dict(plat="vivo", ips=["106.120.181.10"], ttl=60, kind="tls"),
    "experiment.appstore.vivo.com.cn": dict(plat="vivo", ips=["106.120.181.12"], ttl=60, kind="tls"),
    "analytics.163.com": dict(plat="netease", ips=["59.111.181.10"], ttl=60, kind="tls"),
    "music.163.com": dict(plat="netease", ips=["59.111.181.60"], ttl=60, kind="quic"),
    "item.jd.com": dict(plat="jd", ips=["211.144.24.10"], ttl=60, kind="tls"),
    "img14.360buyimg.com": dict(plat="jd", ips=["211.144.24.20"], ttl=60, kind="quic"),
    "apimobile.meituan.com": dict(plat="meituan", ips=["103.37.152.10"], ttl=60, kind="tls"),
    "p0.meituan.net": dict(plat="meituan", ips=["103.37.152.20"], ttl=60, kind="quic"),
    "edith.xiaohongshu.com": dict(plat="xiaohongshu", ips=["117.185.132.10"], ttl=60, kind="tls"),
    "sns-webpic-qc.xhscdn.com": dict(plat="xiaohongshu", ips=["117.185.132.20"], ttl=60, kind="quic"),
    "api.weibo.cn": dict(plat="weibo", ips=["123.125.106.10"], ttl=60, kind="tls"),
    "t.api.xiaojukeji.com": dict(plat="didi", ips=["106.120.181.30"], ttl=60, kind="tls"),
    "nvidia.geforcenow.com": dict(plat="nvidia", ips=["184.51.198.10"], ttl=60, kind="quic"),
    "patch-dl.steampowered.com": dict(plat="steam", ips=["23.32.240.20"], ttl=60, kind="quic"),
    "github.com": dict(plat="github", ips=["140.82.112.3"], ttl=60, kind="tls"),
    "objects.githubusercontent.com": dict(plat="github", ips=["185.199.108.133"], ttl=60, kind="quic"),
    "incoming.telemetry.mozilla.org": dict(plat="mozilla", ips=["35.161.13.103"], ttl=60, kind="tls"),
    "www.linkedin.com": dict(plat="linkedin", ips=["108.174.10.10"], ttl=60, kind="tls"),
    "api.twitter.com": dict(plat="twitter", ips=["104.244.42.66"], ttl=60, kind="tls"),
    "api.telegram.org": dict(plat="telegram", ips=["149.154.167.220"], ttl=300, kind="tls"),
    "gateway.discord.gg": dict(plat="discord", ips=["162.159.135.232"], ttl=300, kind="quic"),
    "game.zwift.com": dict(plat="zwift", ips=["104.18.4.30"], ttl=60, kind="tls"),
    "cdn.tiendanube.com": dict(plat="tiendanube", ips=["190.104.30.10"], ttl=60, kind="tls"),
    "app.drumee.com": dict(plat="drumee", ips=["51.254.114.10"], ttl=60, kind="tls"),
    # ---------------------------------------------------------------- ad / analytics
    "alog.umeng.com": dict(plat="umeng", ips=["157.0.148.10"], ttl=60, kind="tls"),
    "ulogs.umeng.com": dict(plat="umeng", ips=["157.0.148.12"], ttl=60, kind="tls"),
    "cnlogs.umengcloud.com": dict(plat="umeng", ips=["106.11.208.10"], ttl=60, kind="tls"),
    "sdk.open.phone.igexin.com": dict(plat="getui", ips=["122.14.52.10"], ttl=60, kind="tls"),
    "sdk.jpush.cn": dict(plat="jpush", ips=["114.80.48.10"], ttl=120, kind="tls"),
    "tags.api.jpush.io": dict(plat="jpush", ips=["114.80.48.12"], ttl=120, kind="tls"),
    "api.growingio.com": dict(plat="growingio", ips=["47.102.14.10"], ttl=60, kind="tls"),
    "sdkp.ssa.cn": dict(plat="sensorsdata", ips=["121.43.100.10"], ttl=60, kind="tls"),
    "api2.appsflyer.com": dict(plat="appsflyer", ips=["104.18.30.10"], ttl=60, kind="tls"),
    "app.appsflyer.com": dict(plat="appsflyer", ips=["104.18.30.12"], ttl=60, kind="tls"),
    "app.adjust.com": dict(plat="adjust", ips=["185.151.204.10"], ttl=60, kind="tls"),
    "api-eu.mixpanel.com": dict(plat="mixpanel", ips=["35.186.192.10"], ttl=60, kind="tls"),
    "api2.amplitude.com": dict(plat="amplitude", ips=["52.1.88.10"], ttl=60, kind="tls"),
    "app.adjust.world": dict(plat="adjust", ips=["185.151.204.12"], ttl=60, kind="tls"),
    "sdk-api-v1.safekiddo.net": dict(plat="safekiddo", ips=["52.59.10.10"], ttl=60, kind="tls"),
    "bidder.criteo.com": dict(plat="criteo", ips=["178.250.10.10"], ttl=60, kind="tls"),
    "trc.taboola.com": dict(plat="taboola", ips=["54.243.10.10"], ttl=60, kind="tls"),
    "api.unityads.unity3d.com": dict(plat="unity", ips=["34.96.80.10"], ttl=60, kind="tls"),
    "api.adsnet.applovin.com": dict(plat="applovin", ips=["35.186.220.10"], ttl=60, kind="tls"),
    "ads.api.vungle.com": dict(plat="vungle", ips=["52.6.10.10"], ttl=60, kind="tls"),
    # ---------------------------------------------------------------- time / infra
    "time.windows.com": dict(plat="ntp", ips=["20.189.79.72"], ttl=300, kind="ntp"),
    "time.apple.com": dict(plat="ntp", ips=["17.253.4.125"], ttl=300, kind="ntp"),
    "time.google.com": dict(plat="ntp", ips=["216.239.35.0"], ttl=300, kind="ntp"),
    "cn.pool.ntp.org": dict(plat="ntp_cn", ips=["114.118.7.163"], ttl=300, kind="ntp"),
    "ntsc.ac.cn": dict(plat="ntp_cn", ips=["159.138.58.2"], ttl=300, kind="dns"),
}

# ---------------------------------------------------------------------------
# device profiles
# ---------------------------------------------------------------------------
# Each profile:
#   tag          short label shown in the GUI
#   kind         router label (手机 / 平板 / PC / IoT ...)
#   os           recommended OUI vendor key (see OUI_HINTS in sim)
#   hosts        weighted host pool, (host, weight, role)
#   role "browser" -> produced by the in-app browser, "app" -> by an SDK
#   ua           default User-Agent index into USER_AGENTS
PROFILES = {
    "iphone": dict(
        tag="iPhone", kind="手机", os="apple", ua="iPhone",
        hosts=[
            ("captive.apple.com", 6, "browser"),
            ("www.apple.com", 2, "browser"),
            ("gateway.icloud.com", 8, "app"),
            ("courier.push.apple.com", 6, "app"),
            ("gsp-ssl.ls.apple.com", 5, "app"),
            ("api-glb-sgpa.smoot.apple.com", 3, "app"),
            ("weather-data.apple.com", 2, "app"),
            ("iosapps.itunes.apple.com", 3, "app"),
            ("mesu.apple.com", 2, "app"),
            ("www.instagram.com", 4, "app"),
            ("i.instagram.com", 5, "app"),
            ("scontent-sin6-2.cdninstagram.com", 6, "app"),
            ("g.whatsapp.net", 5, "app"),
            ("media-sin2-1.cdn.whatsapp.net", 4, "app"),
            ("i.ytimg.com", 5, "app"),
            ("rr3---sn-npoe7nes.googlevideo.com", 6, "app"),
            ("www.youtube.com", 3, "app"),
            ("spclient.wg.spotify.com", 3, "app"),
            ("gateway.discord.gg", 2, "app"),
            ("api2.appsflyer.com", 4, "sdk"),
            ("app.adjust.com", 3, "sdk"),
            ("cnlogs.umengcloud.com", 3, "sdk"),
            ("api2.amplitude.com", 2, "sdk"),
            ("googleads.g.doubleclick.net", 3, "ad"),
            ("pagead2.googlesyndication.com", 2, "ad"),
            ("time.apple.com", 2, "infra"),
            ("www.gstatic.com", 2, "browser"),
            ("github.com", 1, "browser"),
        ]),
    "ipad": dict(
        tag="iPad", kind="平板", os="apple", ua="iPad",
        hosts=[
            ("captive.apple.com", 6, "browser"),
            ("www.apple.com", 3, "browser"),
            ("gateway.icloud.com", 6, "app"),
            ("courier.push.apple.com", 4, "app"),
            ("iosapps.itunes.apple.com", 4, "app"),
            ("www.youtube.com", 4, "browser"),
            ("rr3---sn-npoe7nes.googlevideo.com", 6, "browser"),
            ("occ-0-6-1.1.nflxso.net", 5, "app"),
            ("i.instagram.com", 3, "app"),
            ("cdn.tiendanube.com", 2, "browser"),
            ("api2.appsflyer.com", 3, "sdk"),
            ("googleads.g.doubleclick.net", 3, "ad"),
            ("api.telegram.org", 2, "browser"),
            ("time.apple.com", 2, "infra"),
        ]),
    "android": dict(
        tag="Android", kind="手机", os="google", ua="Pixel",
        hosts=[
            ("connectivitycheck.gstatic.com", 6, "browser"),
            ("www.google.com", 2, "browser"),
            ("www.gstatic.com", 7, "app"),
            ("play.googleapis.com", 6, "app"),
            ("firebaselogging.googleapis.com", 5, "sdk"),
            ("www.googletagmanager.com", 3, "browser"),
            ("update.googleapis.com", 3, "app"),
            ("redirector.gvt1.com", 4, "app"),
            ("v16-webapp-prime.tiktok.com", 5, "app"),
            ("mon.tiktokv.com", 4, "sdk"),
            ("api.tiktokv.com", 3, "sdk"),
            ("www.youtube.com", 4, "app"),
            ("i.ytimg.com", 4, "app"),
            ("rr3---sn-npoe7nes.googlevideo.com", 5, "app"),
            ("api.twitter.com", 2, "app"),
            ("www.linkedin.com", 2, "browser"),
            ("googleads.g.doubleclick.net", 5, "ad"),
            ("pagead2.googlesyndication.com", 4, "ad"),
            ("www.google-analytics.com", 4, "sdk"),
            ("www.appsflyer.com", 3, "sdk"),
            ("app.adjust.com", 3, "sdk"),
            ("sdk-api-v1.safekiddo.net", 2, "sdk"),
            ("api.unityads.unity3d.com", 2, "ad"),
            ("applovin-sdk.applovin.com", 2, "ad"),
            ("clients3.google.com", 2, "browser"),
            ("www.drumee.com", 4, "browser"),
            ("api2.amplitude.com", 2, "sdk"),
            ("api2.appsflyer.com", 3, "sdk"),
        ]),
    "harmony": dict(
        tag="HarmonyOS", kind="手机", os="huawei", ua="HUAWEI Mate 60",
        hosts=[
            ("www.huaweicloud.com", 4, "browser"),
            ("metrics1.data.hicloud.com", 7, "sdk"),
            ("query.hicloud.com", 6, "app"),
            ("hispaceapp.huawei.com", 4, "app"),
            ("ads.huaweimobile.com", 4, "ad"),
            ("www.google.com", 1, "browser"),
            ("v16-webapp-prime.tiktok.com", 4, "app"),
            ("mon.tiktokv.com", 3, "sdk"),
            ("api.weibo.cn", 4, "app"),
            ("datacollect-ump.umeng.com", 5, "sdk"),
            ("cnlogs.umengcloud.com", 4, "sdk"),
            ("sdk.open.phone.igexin.com", 4, "sdk"),
            ("sdk.jpush.cn", 3, "sdk"),
            ("api.bilibili.com", 4, "app"),
            ("short.weixin.qq.com", 5, "app"),
            ("szextshort.weixin.qq.com", 4, "app"),
            ("time.windows.com", 2, "infra"),
        ]),
    "hyperos": dict(
        tag="Xiaomi/HyperOS", kind="手机", os="xiaomi", ua="MI 14",
        hosts=[
            ("api.io.mi.com", 7, "app"),
            ("tracking.miui.com", 7, "sdk"),
            ("metric.data.miui.com", 6, "sdk"),
            ("miui.com", 3, "app"),
            ("www.google.com", 2, "browser"),
            ("api.taobao.com", 5, "app"),
            ("h5api.m.taobao.com", 4, "app"),
            ("gw.alicdn.com", 5, "app"),
            ("appacs.alipay.com", 4, "app"),
            ("mdap.alipay.com", 5, "sdk"),
            ("api.vivo.com.cn", 2, "sdk"),
            ("v5-dy-o-abtest.zjcdn.com", 4, "app"),
            ("aweme.snssdk.com", 5, "app"),
            ("mon.snssdk.com", 4, "sdk"),
            ("log.snssdk.com", 4, "sdk"),
            ("tags.api.jpush.io", 3, "sdk"),
            ("android.bugly.qq.com", 4, "sdk"),
            ("sdk.jpush.cn", 3, "sdk"),
            ("api.growingio.com", 2, "sdk"),
            ("sdkp.ssa.cn", 2, "sdk"),
            ("time.windows.com", 2, "infra"),
        ]),
    "windows": dict(
        tag="Windows 11", kind="PC", os="microsoft", ua="Windows 11",
        hosts=[
            ("www.msftconnecttest.com", 6, "browser"),
            ("www.msn.com", 3, "browser"),
            ("settings-win.data.microsoft.com", 7, "app"),
            ("v10.events.data.microsoft.com", 6, "sdk"),
            ("login.live.com", 3, "app"),
            ("edge.microsoft.com", 4, "app"),
            ("windowsupdate.microsoft.com", 3, "app"),
            ("c.bing.com", 4, "sdk"),
            ("bat.bing.com", 3, "ad"),
            ("www.microsoft.com", 4, "browser"),
            ("d1.awsstatic.com", 3, "browser"),
            ("cachefly.fastly.net", 3, "browser"),
            ("github.com", 4, "browser"),
            ("objects.githubusercontent.com", 3, "browser"),
            ("patch-dl.steampowered.com", 5, "app"),
            ("cdn.jsdelivr.net", 3, "browser"),
            ("challenges.cloudflare.com", 3, "browser"),
            ("e1234.dscb.akamaiedge.net", 3, "browser"),
            ("time.windows.com", 3, "infra"),
        ]),
    "mac": dict(
        tag="MacBook", kind="PC", os="apple", ua="MacBook",
        hosts=[
            ("captive.apple.com", 5, "browser"),
            ("www.apple.com", 4, "browser"),
            ("gateway.icloud.com", 6, "app"),
            ("courier.push.apple.com", 5, "app"),
            ("iosapps.itunes.apple.com", 3, "app"),
            ("www.gstatic.com", 4, "browser"),
            ("www.youtube.com", 5, "browser"),
            ("rr3---sn-npoe7nes.googlevideo.com", 6, "browser"),
            ("github.com", 4, "browser"),
            ("incoming.telemetry.mozilla.org", 3, "sdk"),
            ("cachefly.fastly.net", 3, "browser"),
            ("challenges.cloudflare.com", 2, "browser"),
            ("time.apple.com", 3, "infra"),
            ("www.linkedin.com", 3, "browser"),
        ]),
    "console": dict(
        tag="Switch", kind="游戏机", os="nintendo", ua="Nintendo Switch",
        hosts=[
            ("www.microsoft.com", 2, "browser"),
            ("api.zhihu.com", 3, "app"),
            ("www.youtube.com", 4, "app"),
            ("rr3---sn-npoe7nes.googlevideo.com", 4, "app"),
            ("incoming.telemetry.mozilla.org", 2, "sdk"),
            ("time.windows.com", 2, "infra"),
        ]),
    "iot": dict(
        tag="智能设备", kind="IoT", os="esp", ua="Android",
        hosts=[
            ("time.windows.com", 5, "infra"),
            ("www.google.com", 3, "browser"),
            ("www.apple.com", 2, "browser"),
            ("gateway.icloud.com", 2, "app"),
        ]),
}

# ---------------------------------------------------------------------------
# platforms that never appear as a literal host rule
# ---------------------------------------------------------------------------
# Some profile host strings refer to platform-only hosts that we still want a
# record for.  They are folded into HOSTS lazily by ``ensure_host`` below.
_EXTRA = {
    "www.instagram.com": dict(plat="instagram", ips=["157.240.7.63"], ttl=300, kind="tls"),
    "www.appsflyer.com": dict(plat="appsflyer", ips=["104.18.30.14"], ttl=60, kind="tls"),
    "applovin-sdk.applovin.com": dict(plat="applovin", ips=["35.186.220.12"], ttl=60, kind="tls"),
    "www.huaweicloud.com": dict(plat="huawei", ips=["117.78.24.20"], ttl=60, kind="tls"),
    "ads.huaweimobile.com": dict(plat="huawei", ips=["119.3.240.10"], ttl=60, kind="tls"),
    "datacollect-ump.umeng.com": dict(plat="umeng", ips=["106.11.208.12"], ttl=60, kind="tls"),
    "api.bilibili.com": dict(plat="bilibili", ips=["119.3.70.190"], ttl=60, kind="tls"),
    "cdn.jsdelivr.net": dict(plat="cloudflare", ips=["104.16.85.20"], ttl=300, kind="quic"),
    "api.zhihu.com": dict(plat="cloudflare", ips=["118.89.204.10"], ttl=60, kind="tls"),
    "miui.com": dict(plat="xiaomi", ips=["111.206.81.10"], ttl=60, kind="tls"),
    "clients3.google.com": dict(plat="captive", ips=["142.250.4.49"], ttl=240, kind="dns"),
    "connectivitycheck.plataro.com": dict(plat="captive", ips=["104.16.132.229"], ttl=240, kind="dns"),
}
HOSTS.update(_EXTRA)


def host_id(host: str) -> str:
    return host.split(".")[0] if host else "?"


def platform_distribution():
    out = {}
    for host, rec in HOSTS.items():
        pid = rec["plat"]
        out[pid] = out.get(pid, 0) + 1
    return out
