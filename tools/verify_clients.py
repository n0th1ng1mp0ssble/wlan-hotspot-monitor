# -*- coding: utf-8 -*-
"""管理员会话下验证：热点客户端 + 型号识别 + 刷新耗时。"""

import sys
import time
import tkinter

HERE = __import__("os").path.dirname(__import__("os").path.dirname(
    __import__("os").path.abspath(__file__)))
sys.path.insert(0, __import__('os').path.join(HERE, 'backend'))

import appwin    # noqa: E402
import realgw    # noqa: E402


def main():
    gw = realgw.Gateway()
    gw.refresh_adapters()
    gw.hotspot_refresh()
    print("admin:", __import__("apmode").is_admin(), flush=True)
    print("hotspot:", gw.hotspot.get("state"), "clients:", gw.hotspot.get("clientCount"),
          flush=True)

    root = tkinter.Tk()
    app = appwin.App(root, gw)
    root.update()
    app.refresh()
    for _ in range(12):
        root.update()
        time.sleep(0.5)

    print("\n=== 已连接（系统热点） ===", flush=True)
    for i in app.tv_clients.get_children():
        print("   ", app.tv_clients.item(i)["values"], flush=True)

    print("\n=== 设备（抓包） ===", flush=True)
    for i in app.tv_dev.get_children():
        print("   ", app.tv_dev.item(i)["values"], flush=True)

    print("\n=== 刷新耗时 ===", flush=True)
    for _ in range(5):
        t0 = time.time()
        app.refresh_view()
        root.update()
        print("   %.0f ms" % ((time.time() - t0) * 1000), flush=True)
        time.sleep(0.4)

    snap = app.snap
    print("\n设备数:", len(snap["devices"]), "帧:", snap["capture_stats"].get("frames"),
          flush=True)
    root.after(100, root.destroy)
    root.mainloop()
    gw.capture_stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
