# -*- coding: utf-8 -*-
"""验证：网速统计、累计用量、限速（真实创建/删除 QoS 策略）。"""

import os
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "backend"))

import limit       # noqa: E402
import realgw      # noqa: E402


def main():
    print("QoS 可用:", limit.available())
    gw = realgw.Gateway(log=lambda t, tag="": print(("[%s] " % tag if tag else "") + t))
    gw.refresh_adapters()
    gw.hotspot_refresh()
    gw.pick_capture_adapter()
    print("抓包:", gw.capture_start().get("ok"))
    for i in range(4):
        time.sleep(2)
        snap = gw.snapshot()
        print("\n第 %d 次取样  帧=%s" % (i + 1, snap["capture_stats"].get("frames")))
        for d in snap["devices"]:
            print("   %-15s 下载 %-10s 上传 %-10s 累计 %s（↓%s ↑%s）"
                  % (d["ip"], "%d B/s" % d["down_bps"], "%d B/s" % d["up_bps"],
                     human(d.get("total", 0)), human(d.get("down_total", 0)),
                     human(d.get("up_total", 0))))
    devs = snap["devices"]
    if devs:
        ip = devs[0]["ip"]
        print("\n=== 限速测试：%s -> 500 kbps ===" % ip)
        r = gw.set_limit(ip, 500)
        print("设置:", r)
        print("当前策略:", limit.list_limits())
        time.sleep(1)
        print("快照里的 limit_kbps:", gw.snapshot()["devices"][0].get("limit_kbps"))
        r2 = gw.set_limit(ip, 0)
        print("取消:", r2)
        print("当前策略:", limit.list_limits())
    gw.capture_stop()
    return 0


def human(n):
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return ("%d%s" % (n, u)) if u == "B" else ("%.1f%s" % (n, u))
        n /= 1024


if __name__ == "__main__":
    sys.exit(main())
