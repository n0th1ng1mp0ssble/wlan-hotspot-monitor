# -*- coding: utf-8 -*-
"""WLAN 热点 + 流量监控（无门户认证）。

窗口里只有三件事：
  1. 热点：SSID / 密码 / 加密 / 频段，启动停止，真实连接者列表
  2. 流量：抓到每台设备访问的域名/平台/应用意图（DNS + SNI + QUIC + 明文 HTTP）
  3. 日志：每一步系统调用的原话

不做：门户劫持、账号登录、认证后放行。手机连上热点即可正常上网。
"""

import ctypes
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BACKEND = os.path.join(ROOT, "backend")
if BACKEND not in sys.path:
    sys.path.insert(0, BACKEND)

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SETTINGS = os.path.join(ROOT, "settings.json")
LOG = os.path.join(os.environ.get("TEMP", "."), "wlan_watch.log")


def log(text, tag=""):
    print(("[%s] " % tag if tag else "") + text, flush=True)


def load_settings():
    data = {"ssid": "WLAN-Hotspot", "password": "wlan12345678"}
    if os.path.exists(SETTINGS):
        try:
            with open(SETTINGS, encoding="utf-8") as fh:
                data.update(json.load(fh))
        except Exception:
            pass
    return data


def main():
    import apmode
    import realgw
    import netinfo

    settings = load_settings()
    if not apmode.is_admin():
        log("需要管理员权限（热点控制 + 抓包）", "err")
        return 2
    log("管理员权限：已确认", "ok")

    gw = realgw.Gateway(log=log)
    gw.hotspot_refresh()
    if gw.hotspot.get("state") != "On":
        log("启动热点…", "hotspot")
        gw.hotspot_start(settings["ssid"], settings["password"], "wpa2", "5")
        gw.hotspot_refresh()
    ip = gw.hotspot_ip()
    log("热点状态: %s | SSID: %s | 地址: %s"
        % (gw.hotspot.get("state"), gw.hotspot.get("ssid"), ip))

    # 抓包：必须在热点网卡上（这样才能看到手机上经过的流量）
    gw.refresh_adapters()
    gw.pick_capture_adapter()
    log("抓包网卡: %s" % ((gw.capture_adapter or {}).get("display_name") or "未找到"))
    cap = gw.capture_start()
    log("抓包: %s" % cap, "ok" if cap.get("ok") else "err")

    log("=" * 64)
    log("手机连上热点后，这里会显示每台设备在访问什么。Ctrl+C 退出。")
    log("=" * 64)
    try:
        while True:
            time.sleep(5)
            snap = gw.snapshot()
            hs = snap["hotspot"]
            st = snap["capture_stats"]
            log("客户端 %s | 帧 %s | 设备 %d"
                % (hs.get("clientCount"), st.get("frames", 0), len(snap["devices"])))
            for d in snap["devices"][:6]:
                log("   %-15s %-17s %5d包  %s"
                    % (d["ip"], d["mac"], d["packets"],
                       (d["top_app"] + " · " + d["top_what"]) if d["top_app"] else "-"))
    except KeyboardInterrupt:
        pass
    finally:
        gw.capture_stop()
        log("已退出（热点保持开启）", "sys")
    return 0


if __name__ == "__main__":
    sys.exit(main())
