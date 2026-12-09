# -*- coding: utf-8 -*-
"""无界面验证窗口数据：直接构造 App，跑几秒后读控件内容。"""

import os
import sys
import tkinter as tk

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "backend"))

import appwin    # noqa: E402
import realgw    # noqa: E402


def main():
    gw = realgw.Gateway()
    root = tk.Tk()
    app = appwin.App(root, gw)
    result = {}

    def check():
        try:
            app.refresh_view()
        except Exception as exc:
            result["error"] = str(exc)
        result["clients"] = [app.tv_clients.item(i)["values"] for i in app.tv_clients.get_children()]
        result["devices"] = [app.tv_dev.item(i)["values"] for i in app.tv_dev.get_children()]
        result["flows"] = [app.tv_flow.item(i)["values"] for i in app.tv_flow.get_children()][:8]
        result["log"] = app.txt_log.get("1.0", "end").strip().splitlines()[-6:]
        # 选中第一台设备看域名
        kids = app.tv_dev.get_children()
        if kids:
            app.tv_dev.selection_set(kids[0])
            app._on_device_select()
            result["selected_flows"] = [app.tv_flow.item(i)["values"]
                                        for i in app.tv_flow.get_children()][:8]
            result["summary"] = app.lbl_dev.cget("text")
        print("=== 客户端 ===")
        for c in result["clients"]:
            print("   ", c)
        print("=== 设备 ===")
        for d in result["devices"]:
            print("   ", d)
        print("=== 域名（选中设备）===")
        for f in result.get("selected_flows", []):
            print("   ", f)
        print("=== 归纳 ===")
        print("   ", result.get("summary", "-"))
        print("=== 日志 ===")
        for line in result["log"]:
            print("   ", line)
        gw.capture_stop()
        root.destroy()

    root.after(9000, check)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
