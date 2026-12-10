# -*- coding: utf-8 -*-
"""WLAN 热点 + 流量监控 —— PyInstaller 打包配置。

打包结果：dist\\WLAN-Monitor\\WLAN-Monitor.exe

要点：
  * 数据文件 backend/data（平台规则 + OUI 库）必须带上，否则平台识别失效
  * 不打包 manuf.txt（3MB 源数据，运行时不需要）
  * 需要管理员权限（UAC manifest）
"""

import os
import sys

import PyInstaller.__main__

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "WLAN-Monitor"
ICON = os.path.join(HERE, "app.ico")

HELP = """
WLAN 热点 + 流量监控
====================

1. 双击 WLAN-Monitor.exe（会弹 UAC，点“是”）
2. 程序自动开启 Wi-Fi 热点，并开始抓包
3. 手机连上热点后，窗口里能看到：
   - 已连接设备（MAC / 主机名 / IP）
   - 每台设备访问的域名、平台、可能在做的事
   - 实时下载/上传速率、累计用量
   - 限速（Windows QoS，只整形上行）
4. 右上角“浮动流量卡”可以拖到桌面任意位置

依赖：Npcap（抓包驱动）
  下载：https://npcap.com/#download
  安装时勾选 “Install Npcap in WinPcap API-compatible Mode”

设置文件：settings.json（SSID / 密码），首次运行会在 exe 同目录生成。
"""


def main():
    args = [
        os.path.join(HERE, "portal.py"),
        "--name", NAME,
        "--noconfirm",
        "--clean",
        "--windowed",
        # 不写 uac-admin 清单：改为程序内自动提权，避免直接双击时无法启动
        "--icon", ICON,
        "--paths", os.path.join(HERE, "backend"),
        "--add-data", os.path.join(HERE, "backend", "data") + ";backend/data",
        "--hidden-import", "traffic_card",
        "--hidden-import", "traffic_float",
        "--hidden-import", "limit",
        "--hidden-import", "identify",
        "--hidden-import", "npcap",
        "--hidden-import", "dpi",
        "--hidden-import", "traffic",
        "--hidden-import", "netinfo",
        "--hidden-import", "apmode",
        "--hidden-import", "realgw",
        "--hidden-import", "data.platforms",
        "--hidden-import", "data.oui",
        "--hidden-import", "data.intel",
        "--hidden-import", "tkinter",
        "--hidden-import", "tkinter.ttk",
        "--hidden-import", "tkinter.messagebox",
        "--collect-submodules", "backend",
        "--distpath", os.path.join(HERE, "dist"),
        "--workpath", os.path.join(HERE, "build"),
        "--specpath", os.path.join(HERE, "build"),
    ]
    if os.path.exists(ICON):
        args += []
    else:
        print("警告：找不到图标", ICON)
    print("PyInstaller 参数：")
    for a in args:
        print("   ", a)
    PyInstaller.__main__.run(args)
    out = os.path.join(HERE, "dist", NAME, NAME + ".exe")
    print("\n完成：", out, os.path.exists(out))
    # 附上使用说明
    dist = os.path.join(HERE, "dist", NAME)
    if os.path.isdir(dist):
        with open(os.path.join(dist, "使用说明.txt"), "w", encoding="utf-8") as fh:
            fh.write(HELP)
        print("已写入使用说明.txt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
