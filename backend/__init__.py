# -*- coding: utf-8 -*-
"""WLAN 热点 + 流量监控 后端。

    portal.py         双击入口（开窗口）
    backend/appwin.py 窗口：热点 / 连接者 / 设备 / 域名平台 / 明文 HTTP / 日志
    backend/realgw.py 热点控制 + Npcap 抓包 + 设备聚合
    backend/apmode.py WinRT 移动热点（SSID/密码/加密/频段）、提权
    backend/netinfo.py 网卡枚举（名字与「网络连接」一致）
    backend/npcap.py   真实抓包（pcap_loop 回调，已验证可用）
    backend/dpi.py     二层~七层解析：TLS SNI / QUIC / DNS / HTTP / mDNS / DHCP
    backend/traffic.py 设备 -> 域名 -> 平台 -> 应用意图 的聚合与推断
    backend/data/      平台域名规则、设备厂商库
"""

__version__ = "2.0.0"
