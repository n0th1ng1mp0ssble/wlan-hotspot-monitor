# -*- coding: utf-8 -*-
"""WLAN 热点 + 流量监控（经典款：状态栏 + 上行网卡表 + 热点控制 + 设备平台分布 + 数据包流向 + 日志）。

这是「返回上一个款式」要恢复的布局：
  * 顶部：管理员状态 / 模式 / SSID 徽标
  * 上行网卡表：点一行 = 选中「共享哪张网卡的流量」
  * 热点按钮行：启动热点 / 停止 / 修复共享
  * 中部左：设备列表   中：平台分布   右：数据包流向（点一行看逐层解析）
  * 底部：日志窗口（网关事件 + 系统调用的原话）

流量统计（网速 / 累计用量 / 限速）作为独立面板保留在右侧，不挤占主布局。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import tkinter as tk
from tkinter import messagebox, ttk

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import apmode          # noqa: E402
import realgw          # noqa: E402
import traffic_card    # noqa: E402
import identify        # noqa: E402

UI_FONT = ("Microsoft YaHei UI", 9)
MONO = ("Consolas", 9)
TITLE = ("Microsoft YaHei UI", 12, "bold")
HEAD = ("Microsoft YaHei UI", 9, "bold")
AUTH_CHOICES = [("WPA2", "wpa2"), ("WPA3", "wpa3"), ("WPA2/WPA3 混合", "both")]
BAND_CHOICES = [("自动", "auto"), ("2.4 GHz", "2.4"), ("5 GHz", "5")]
SETTINGS = os.path.join(os.path.dirname(HERE), "settings.json")


def fmt_bytes(n) -> str:
    try:
        n = float(n or 0)
    except (TypeError, ValueError):
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024
    return "-"


def fmt_rate(bps) -> str:
    try:
        b = float(bps or 0)
    except (TypeError, ValueError):
        return "-"
    if b < 1024:
        return "%.0f B/s" % b
    if b < 1024 * 1024:
        return "%.1f KB/s" % (b / 1024)
    return "%.2f MB/s" % (b / 1024 / 1024)


def fmt_ago(ts) -> str:
    if not ts:
        return "-"
    d = max(0, time.time() - ts)
    if d < 60:
        return "%d 秒前" % d
    if d < 3600:
        return "%d 分钟前" % (d / 60)
    return "%d 小时前" % (d / 3600)


class App:
    def __init__(self, root: tk.Tk, gw: realgw.Gateway):
        self.root = root
        self.gw = gw
        self.gw.log_sink = self.log
        self.snap = {}
        self.selected_ip = ""
        self._build()
        self.root.after(400, self._tick)
        self.root.after(600, self._boot)

    # ==================================================================
    # 布局
    # ==================================================================
    def _build(self):
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        # Tk 报的是缩放后的逻辑像素；按可用区域取窗口，留出任务栏
        w = max(1120, min(sw - 40, 1560))
        h = max(680, sh - 80)
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2 - 10)
        self.root.geometry("%dx%d+%d+%d" % (w, h, x, y))
        self.root.title("WLAN 热点 + 流量监控")
        self.root.minsize(min(980, w), min(620, h))
        self._win_w = w
        # 窗口够宽时才让右栏显示流量卡，否则卡片自动隐藏（点“浮动流量卡”仍可用）
        self._show_card_inline = w >= 1240
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", font=UI_FONT)
        style.configure("Treeview", rowheight=22)
        style.configure("Treeview.Heading", font=HEAD)
        style.configure("TNotebook.Tab", padding=(12, 4))

        self._status_bar()
        self._adapter_table().pack(fill="x", padx=10, pady=(6, 0))
        self._hotspot_bar().pack(fill="x", padx=10, pady=(6, 0))
        # 日志先占住底部空间，主区拿剩下的
        self._log_panel().pack(side="bottom", fill="x", padx=10, pady=(6, 8))
        self._main_area().pack(fill="both", expand=True, padx=10, pady=(6, 0))
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    # -- 1. 状态栏 ------------------------------------------------------
    def _status_bar(self):
        bar = ttk.Frame(self.root, padding=(10, 8, 10, 0))
        bar.pack(fill="x")
        self.lbl_title = ttk.Label(bar, text="WLAN 热点 + 流量监控", font=TITLE)
        self.lbl_title.pack(side="left")
        self.lbl_badge = ttk.Label(bar, text="", foreground="#0a6")
        self.lbl_badge.pack(side="left", padx=12)
        ttk.Button(bar, text="以管理员身份重启", command=self.elevate).pack(side="right")
        ttk.Button(bar, text="浮动流量卡", command=self.show_float_card).pack(side="right", padx=6)

    # -- 2. 上行网卡表 ---------------------------------------------------
    def _adapter_table(self):
        f = ttk.LabelFrame(self.root, text=" 上行网卡（点一行 = 共享这张网卡的流量） ", padding=4)
        cols = ("name", "ip", "gw", "state", "up")
        self.tv_adapter = ttk.Treeview(f, columns=cols, show="headings", height=3,
                                       selectmode="browse")
        for c, w, t in zip(cols, (170, 130, 120, 70, 190),
                           ("网卡", "IPv4", "网关", "状态", "说明")):
            self.tv_adapter.heading(c, text=t)
            self.tv_adapter.column(c, width=w, minwidth=60, stretch=(c == "up"))
        self.tv_adapter.pack(fill="x")
        self.tv_adapter.bind("<<TreeviewSelect>>", self._on_adapter_select)
        ttk.Label(f, text="选中网卡即设为 ICS 公用网络、热点网卡为专用网络；点「修复共享」生效",
                  foreground="#777").pack(fill="x", pady=(2, 0))
        return f

    # -- 3. 热点控制条 ---------------------------------------------------
    def _hotspot_bar(self):
        f = ttk.LabelFrame(self.root, text=" 热点 ", padding=6)
        r1 = ttk.Frame(f)
        r1.pack(fill="x")
        ttk.Label(r1, text="SSID").pack(side="left")
        self.var_ssid = tk.StringVar()
        ttk.Entry(r1, textvariable=self.var_ssid, width=22).pack(side="left", padx=(4, 10))
        ttk.Label(r1, text="密码").pack(side="left")
        self.var_pass = tk.StringVar()
        ttk.Entry(r1, textvariable=self.var_pass, width=16, show="*").pack(side="left", padx=(4, 10))
        ttk.Label(r1, text="加密").pack(side="left")
        self.var_auth = tk.StringVar(value=AUTH_CHOICES[0][0])
        ttk.Combobox(r1, textvariable=self.var_auth, width=14, state="readonly",
                     values=[a[0] for a in AUTH_CHOICES]).pack(side="left", padx=4)
        ttk.Label(r1, text="频段").pack(side="left", padx=(8, 0))
        self.var_band = tk.StringVar(value=BAND_CHOICES[0][0])
        ttk.Combobox(r1, textvariable=self.var_band, width=9, state="readonly",
                     values=[b[0] for b in BAND_CHOICES]).pack(side="left", padx=4)

        r2 = ttk.Frame(f)
        r2.pack(fill="x", pady=(6, 0))
        ttk.Button(r2, text="应用并启动", command=self.apply_hotspot).pack(side="left")
        ttk.Button(r2, text="停止热点", command=self.stop_hotspot).pack(side="left", padx=6)
        ttk.Button(r2, text="修复共享", command=self.fix_sharing).pack(side="left")
        ttk.Button(r2, text="刷新状态", command=self.refresh).pack(side="left", padx=6)
        self.lbl_hs = ttk.Label(r2, text="读取中…", foreground="#555")
        self.lbl_hs.pack(side="left", padx=12)
        return f

    # -- 4. 主区：设备 / 平台分布 / 数据包流向 ---------------------------
    # ------------------------------------------------------------------
    # 事件处理
    # ------------------------------------------------------------------
    def _on_adapter_select(self, _e=None):
        sel = self.tv_adapter.selection()
        if not sel:
            return
        for a in self.gw.adapters:
            if str(a.get("ifindex") or a.get("name")) == sel[0]:
                self.gw.select_uplink(a)
                self.log("[上行] 已选中 %s" % a.get("display_name"), "sys")
                break

    def _on_device_select(self, _e=None):
        sel = self.tv_dev.selection()
        if not sel:
            return
        self.selected_ip = sel[0]
        self._render_flows(self.selected_ip)

    def _on_client_select(self, _e=None):
        sel = self.tv_clients.selection()
        if not sel:
            return
        ip = str(self.tv_clients.item(sel[0], "values")[0])
        if ip and ip != "-" and self.tv_dev.exists(ip):
            self.tv_dev.selection_set(ip)
            self.tv_dev.see(ip)
            self.selected_ip = ip
            self._render_flows(ip)

    def _render_flows(self, ip: str):
        self.tv_flow.delete(*self.tv_flow.get_children())
        flows = self.gw.analyzer.device_flows(ip) if self.gw.analyzer else []
        for f in flows:
            self.tv_flow.insert("", "end", values=(
                f["host"], f["platform"], f["app"] or "-", f["what"] or "-",
                fmt_bytes(f["bytes"]), fmt_ago(f["last"])))
        summary = self.gw.device_summary(ip) if ip else ""
        if hasattr(self, "lbl_dev"):
            self.lbl_dev.configure(text=("归纳：%s" % summary) if summary else
                                   "在上方设备列表里选一台设备")

    def _main_area(self):
        outer = ttk.Frame(self.root)
        outer.rowconfigure(0, weight=1)
        outer.columnconfigure(0, weight=1)
        frame = ttk.Frame(outer)
        frame.grid(row=0, column=0, sticky="nsew")
        frame.columnconfigure(0, weight=5, minsize=520)
        frame.columnconfigure(1, weight=2, minsize=280)
        frame.columnconfigure(2, weight=4, minsize=400)
        frame.rowconfigure(0, weight=1)

        # ---------------- 左：设备 ----------------
        left = ttk.LabelFrame(frame, text=" 设备 ", padding=4)

        bar = ttk.Frame(left)
        bar.pack(fill="x", pady=(0, 4))
        ttk.Label(bar, text="排序").pack(side="left")
        self.var_sort = tk.StringVar(value="IP")
        ttk.Combobox(bar, textvariable=self.var_sort, width=7, state="readonly",
                     values=("IP", "下载", "上传", "累计", "最近")).pack(side="left", padx=3)
        self.var_sort_desc = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text="降序", variable=self.var_sort_desc,
                        command=self.refresh_view).pack(side="left", padx=4)
        ttk.Button(bar, text="手动刷新", command=self.refresh_view).pack(side="left", padx=4)
        ttk.Button(bar, text="自适应列宽", command=self._fit_dev_widths).pack(
            side="left", padx=(0, 4))
        self.lbl_count = ttk.Label(bar, text="", foreground="#777")
        self.lbl_count.pack(side="left", padx=6)

        cols = ("ip", "model", "mac", "what", "down", "up", "total", "limit")
        self.tv_dev = ttk.Treeview(left, columns=cols, show="headings", height=5,
                                   selectmode="browse")
        self._dev_widths = {}
        for c, w, t in zip(cols, (84, 88, 92, 96, 70, 70, 74, 46),
                           ("IP", "设备", "MAC", "最近在干什么",
                            "↓下载", "↑上传", "累计", "限速")):
            self.tv_dev.heading(c, text=t, command=lambda cc=c: self._sort_by(cc))
            self.tv_dev.column(c, width=w, minwidth=20, stretch=False,
                               anchor="w" if c in ("model", "what") else "center")
            self._dev_widths[c] = w

        sb = ttk.Scrollbar(left, orient="vertical", command=self.tv_dev.yview)
        hsb = ttk.Scrollbar(left, orient="horizontal", command=self.tv_dev.xview)
        self.tv_dev.configure(yscrollcommand=sb.set, xscrollcommand=hsb.set)
        sb.pack(side="right", fill="y")
        hsb.pack(side="bottom", fill="x")
        self.tv_dev.pack(side="left", fill="both", expand=True)
        self.tv_dev.bind("<ButtonRelease-1>", self._remember_col_widths)
        self.tv_dev.bind("<Button-3>", self._dev_context_menu)
        self.tv_dev.bind("<Double-Button-1>", self._on_dev_double)
        self.tv_dev.bind("<<TreeviewSelect>>", self._on_device_select)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        # ---------------- 中：已连接 + 平台分布 ----------------
        mid = ttk.Frame(frame)
        mid.rowconfigure(0, weight=2)
        mid.rowconfigure(1, weight=3)

        cf = ttk.LabelFrame(mid, text=" 已连接设备（系统热点） ", padding=4)
        self.lbl_clients = ttk.Label(cf, text="读取中…", foreground="#555",
                                     wraplength=290, justify="left")
        self.lbl_clients.pack(fill="x", pady=(0, 3))
        cols = ("ip", "model", "host", "mac")
        self.tv_clients = ttk.Treeview(cf, columns=cols, show="headings", height=4,
                                       selectmode="browse")
        for c, w, t in zip(cols, (98, 92, 96, 110), ("IP", "设备", "主机名", "MAC")):
            self.tv_clients.heading(c, text=t)
            self.tv_clients.column(c, width=w, minwidth=56,
                                   anchor="w" if c in ("model", "host") else "center")
        csb = ttk.Scrollbar(cf, orient="vertical", command=self.tv_clients.yview)
        self.tv_clients.configure(yscrollcommand=csb.set)
        csb.pack(side="right", fill="y")
        self.tv_clients.pack(side="left", fill="both", expand=True)
        self.tv_clients.bind("<<TreeviewSelect>>", self._on_client_select)
        cf.grid(row=0, column=0, sticky="nsew", pady=(0, 6))

        pf = ttk.LabelFrame(mid, text=" 平台分布 ", padding=4)
        cols = ("plat", "bytes", "pkts")
        self.tv_plat = ttk.Treeview(pf, columns=cols, show="headings", height=4,
                                    selectmode="browse")
        for c, w, t in zip(cols, (120, 90, 60), ("平台", "流量", "包")):
            self.tv_plat.heading(c, text=t)
            self.tv_plat.column(c, width=w, minwidth=40, stretch=(c == "plat"),
                                anchor="w" if c == "plat" else "center")
        self.tv_plat.pack(fill="both", expand=True)
        pf.grid(row=1, column=0, sticky="nsew")
        mid.grid(row=0, column=1, sticky="nsew", padx=(0, 8))

        # ---------------- 右：数据包流向 + 限速 ----------------
        right = ttk.Frame(frame)
        right.rowconfigure(0, weight=3)
        right.rowconfigure(1, weight=0)

        ff = ttk.LabelFrame(right, text=" 数据包流向（选中设备在访问什么） ", padding=4)
        cols = ("host", "plat", "app", "what", "bytes", "last")
        self.tv_flow = ttk.Treeview(ff, columns=cols, show="headings", height=5,
                                    selectmode="browse")
        for c, w, t in zip(cols, (140, 62, 58, 74, 54, 54),
                           ("域名（SNI / DNS）", "平台", "应用", "行为", "字节", "最近")):
            self.tv_flow.heading(c, text=t)
            self.tv_flow.column(c, width=w, minwidth=48, stretch=(c == "host"),
                                anchor="w" if c == "host" else "center")
        fsb = ttk.Scrollbar(ff, orient="vertical", command=self.tv_flow.yview)
        fhs = ttk.Scrollbar(ff, orient="horizontal", command=self.tv_flow.xview)
        self.tv_flow.configure(yscrollcommand=fsb.set, xscrollcommand=fhs.set)
        fsb.pack(side="right", fill="y")
        fhs.pack(side="bottom", fill="x")
        self.tv_flow.pack(side="left", fill="both", expand=True)
        ff.grid(row=0, column=0, sticky="nsew")

        lim = ttk.LabelFrame(right, text=" 限速 / 用量 ", padding=4)
        r1 = ttk.Frame(lim)
        r1.pack(fill="x")
        ttk.Label(r1, text="限速").pack(side="left")
        self.var_limit = tk.StringVar(value="")
        ttk.Entry(r1, textvariable=self.var_limit, width=9).pack(side="left", padx=4)
        ttk.Label(r1, text="kbps（0=不限，仅上行）").pack(side="left")
        r2 = ttk.Frame(lim)
        r2.pack(fill="x", pady=(4, 0))
        ttk.Button(r2, text="应用限速", command=self.apply_limit).pack(side="left")
        ttk.Button(r2, text="取消限速", command=lambda: self._set_limit(0)).pack(
            side="left", padx=6)
        ttk.Button(r2, text="全部取消", command=self.clear_limits).pack(side="left")
        self.lbl_limit = ttk.Label(lim, text="", foreground="#0a6", wraplength=370,
                                   justify="left")
        self.lbl_limit.pack(fill="x", pady=(4, 0))
        lim.grid(row=1, column=0, sticky="ew", pady=(6, 0))
        right.grid(row=0, column=2, sticky="nsew")

        # ---------------- 主区下方：归纳 + 流量统计卡 ----------------
        bottom = ttk.Frame(outer)
        bottom.grid(row=1, column=0, sticky="ew", pady=(6, 0))
        self.card = traffic_card.TrafficCard(bottom)
        self.card.pack(side="right", padx=(10, 0))
        self.lbl_dev = ttk.Label(bottom, text="", foreground="#444",
                                 wraplength=1050, justify="left")
        self.lbl_dev.pack(side="left", anchor="n", pady=6)
        self.lbl_dev2 = self.lbl_dev
        return outer

    # ------------------------------------------------------------------
    # 排序
    # ------------------------------------------------------------------
    def _sort_by(self, col: str):
        m = {"down": "下载", "up": "上传", "total": "累计",
             "ip": "IP", "what": "最近"}
        target = m.get(col)
        if not target:
            return
        if self.var_sort.get() == target:
            self.var_sort_desc.set(not self.var_sort_desc.get())
        else:
            self.var_sort.set(target)
            self.var_sort_desc.set(target in ("下载", "上传", "累计"))
        self.refresh_view()

    # ------------------------------------------------------------------
    # 列宽：右键菜单 + 双击表头调宽
    # ------------------------------------------------------------------
    _COL_LABELS = {"ip": "IP", "model": "设备", "mac": "MAC", "what": "最近在干什么",
                   "down": "↓下载", "up": "↑上传", "total": "累计", "limit": "限速"}

    def _set_col_width(self, col: str):
        from tkinter import simpledialog
        label = self._COL_LABELS.get(col, col)
        cur = int(self.tv_dev.column(col, "width"))
        val = simpledialog.askinteger(
            "设置列宽", "「%s」列的宽度（像素）：" % label, initialvalue=cur,
            minvalue=20, maxvalue=900, parent=self.root)
        if not val:
            return
        self._dev_widths[col] = int(val)
        self.tv_dev.column(col, width=int(val), minwidth=20)
        self.log("[列宽] %s = %d px" % (label, val), "sys")

    def _dev_context_menu(self, event):
        """右键表头/表格：列出 8 列，点哪个调哪个。"""
        region = self.tv_dev.identify_region(event.x, event.y)
        col = self.tv_dev.identify_column(event.x)
        idx = None
        if col and col.startswith("#"):
            try:
                idx = int(col[1:]) - 1
            except ValueError:
                idx = None
        m = tk.Menu(self.root, tearoff=0)
        cols = list(self.tv_dev["columns"])
        if idx is not None and 0 <= idx < len(cols):
            c = cols[idx]
            m.add_command(label="调整「%s」列宽…" % self._COL_LABELS.get(c, c),
                          command=lambda cc=c: self._set_col_width(cc))
            m.add_separator()
        for c in cols:
            m.add_command(
                label="%s（当前 %dpx）" % (self._COL_LABELS.get(c, c),
                                          int(self.tv_dev.column(c, "width"))),
                command=lambda cc=c: self._set_col_width(cc))
        m.add_separator()
        m.add_command(label="自适应列宽（铺满）", command=self._fit_dev_widths)
        m.add_command(label="恢复默认列宽", command=self._reset_dev_widths)
        m.tk_popup(event.x_root, event.y_root)

    def _reset_dev_widths(self):
        default = {"ip": 92, "model": 96, "mac": 100, "what": 104,
                   "down": 76, "up": 76, "total": 80, "limit": 52}
        for c, w in default.items():
            self._dev_widths[c] = w
            self.tv_dev.column(c, width=w, minwidth=20)
        self.log("[列宽] 已恢复默认", "sys")

    def _on_dev_double(self, event):
        """双击表头某列：直接弹出该列宽度设置。"""
        if self.tv_dev.identify_region(event.x, event.y) != "heading":
            return
        col = self.tv_dev.identify_column(event.x)
        if not col.startswith("#"):
            return
        try:
            idx = int(col[1:]) - 1
        except ValueError:
            return
        cols = list(self.tv_dev["columns"])
        if 0 <= idx < len(cols):
            self._set_col_width(cols[idx])

    def _remember_col_widths(self, event=None):
        """记住用户拖动后的列宽；只在表头区域松手时才记录。"""
        if getattr(self, "_dev_widths", None) is None:
            self._dev_widths = {}
        if event is not None:
            try:
                region = self.tv_dev.identify_region(event.x, event.y)
            except Exception:
                region = ""
            if region not in ("heading", "separator"):
                return
        for c in self.tv_dev["columns"]:
            try:
                self._dev_widths[c] = int(self.tv_dev.column(c, "width"))
            except Exception:
                pass

    def _apply_dev_widths(self):
        """仅在显式调用时套用记住的列宽（不要在定时刷新里调用）。"""
        for c, w in (getattr(self, "_dev_widths", None) or {}).items():
            try:
                self.tv_dev.column(c, width=w, minwidth=20)
            except Exception:
                pass

    def _fit_dev_widths(self):
        """按内容把列宽铺满可用宽度。"""
        try:
            total_w = self.tv_dev.winfo_width() - 4
        except Exception:
            return
        if total_w < 200:
            return
        weights = {"ip": 1.15, "model": 1.25, "mac": 1.3, "what": 1.5,
                   "down": 1.0, "up": 1.0, "total": 1.05, "limit": 0.7}
        base = total_w / sum(weights.values())
        for c, k in weights.items():
            w = max(36, int(base * k))
            self._dev_widths[c] = w
            self.tv_dev.column(c, width=w)
        self._remember_col_widths()

    # ------------------------------------------------------------------
    # 设备列表排序/渲染
    # ------------------------------------------------------------------
    def _sort_keys(self, devices: list) -> list:
        mode = self.var_sort.get()
        desc = bool(self.var_sort_desc.get())
        if mode == "IP":
            def key(d):
                parts = d["ip"].split(".")
                return tuple(int(p) if p.isdigit() else 0 for p in parts)
        elif mode == "下载":
            key = lambda d: d.get("down_bps", 0)
        elif mode == "上传":
            key = lambda d: d.get("up_bps", 0)
        elif mode == "累计":
            key = lambda d: d.get("total", 0)
        else:  # 最近
            key = lambda d: d.get("last", 0)
        return sorted(devices, key=key, reverse=desc)


    # -- 5. 日志 ---------------------------------------------------------
    def _log_panel(self):
        f = ttk.LabelFrame(self.root, text=" 日志（网关事件 + 系统调用原话） ", padding=4)
        self.txt_log = tk.Text(f, height=6, font=MONO, wrap="none", bg="#0b1220", fg="#cfe3ff")
        sb = ttk.Scrollbar(f, orient="vertical", command=self.txt_log.yview)
        self.txt_log.configure(yscrollcommand=sb.set)
        self.txt_log.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.txt_log.tag_configure("err", foreground="#ff8080")
        self.txt_log.tag_configure("ok", foreground="#7dff9b")
        self.txt_log.tag_configure("sys", foreground="#ffd479")
        return f

    # ==================================================================
    # 日志 / 刷新
    # ==================================================================
    def log(self, text: str, tag: str = "") -> None:
        if not hasattr(self, "txt_log"):
            return
        self.txt_log.insert("end", time.strftime("%H:%M:%S ") + str(text).rstrip() + "\n",
                            (tag,) if tag else ())
        self.txt_log.see("end")

    def _boot(self):
        self.refresh()

    def refresh(self):
        self.gw.refresh_adapters()
        self.gw.hotspot_refresh()
        # 热点没开就自动拉起（否则抓包网卡不存在，什么都抓不到）
        if self.gw.hotspot.get("state") != "On":
            ssid = self.var_ssid.get().strip() or "WLAN-Hotspot"
            pwd = self.var_pass.get() or "wlan12345678"
            if len(pwd) < 8:
                pwd = "wlan12345678"
            self.log("[热点] 当前未开启，尝试启动 %s …" % ssid, "sys")
            self.gw.hotspot_start(ssid, pwd, "wpa2", "auto")
            self.root.after(2500, self._refresh_after_start)
            return
        self._start_capture()

    def _refresh_after_start(self):
        self.gw.refresh_adapters()
        self.gw.hotspot_refresh()
        self.log("[热点] 状态：%s" % self.gw.hotspot.get("state"), "ok")
        self._start_capture()

    def _start_capture(self):
        self.gw.refresh_adapters()
        self.gw.pick_capture_adapter()
        if not self.gw.running:
            res = self.gw.capture_start()
            self.log("[抓包] %s" % (res.get("msg") or res.get("error")),
                     "ok" if res.get("ok") else "err")
        self.render_adapters()
        self.render_hotspot()

    def _tick(self):
        try:
            self.refresh_view()
        except Exception as exc:
            self.log("刷新异常: %s" % exc, "err")
        self.root.after(1500, self._tick)

    def refresh_view(self):
        snap = self.gw.snapshot()
        self.snap = snap

        # ---- 设备表：排序 + 增量更新 ----
        sel = self.tv_dev.selection()
        rows = [d for d in snap["devices"] if d.get("online") or d.get("hosts")]
        rows = self._sort_keys(rows)

        want = []
        for d in rows:
            what = d.get("top_what") or "（未识别）"
            if d.get("top_app"):
                what = "%s · %s" % (d["top_app"], d["top_what"])
            want.append((d["ip"], (
                d["ip"], self._model_of(d), d["mac"], what,
                fmt_rate(d.get("down_bps", 0)), fmt_rate(d.get("up_bps", 0)),
                fmt_bytes(d.get("total", 0)),
                ("%g k" % d["limit_kbps"]) if d.get("limit_kbps") else "-")))

        existing = set(self.tv_dev.get_children())
        wanted = set(ip for ip, _ in want)
        for ip in existing - wanted:
            self.tv_dev.delete(ip)
        for idx, (ip, values) in enumerate(want):
            if ip in existing:
                if tuple(self.tv_dev.item(ip, "values")) != values:
                    self.tv_dev.item(ip, values=values)
                self.tv_dev.move(ip, "", idx)
            else:
                self.tv_dev.insert("", idx, iid=ip, values=values)
        if sel and sel[0] in self.tv_dev.get_children():
            self.tv_dev.selection_set(sel[0])
        if hasattr(self, "lbl_count"):
            self.lbl_count.configure(text="%d 台" % len(want))
        # 不在这里套用列宽：每 1.5 秒覆盖一次会把用户正在拖动的过程覆盖掉

        # ---- 平台分布 ----
        self.tv_plat.delete(*self.tv_plat.get_children())
        for row in (snap.get("platform_stats") or [])[:15]:
            self.tv_plat.insert("", "end", values=(row["platform"],
                                                   fmt_bytes(row["bytes"]),
                                                   row["packets"]))

        # ---- 流量卡 ----
        up = sum(float(d.get("up_total") or 0) for d in snap["devices"])
        down = sum(float(d.get("down_total") or 0) for d in snap["devices"])
        self.card.update_values(up, down)

        # ---- 顶部状态 ----
        st = snap["capture_stats"]
        self.lbl_badge.configure(
            text="抓包 %s · 帧 %s · 包 %s · 设备 %d · %s"
                 % ("运行中" if snap["running"] else "已停止", st.get("frames", 0),
                    snap.get("packets", 0), len(snap["devices"]),
                    "管理员" if snap["admin"] else "普通权限"))

        # ---- 选中设备的流向与归纳 ----
        ip = self._current_ip()
        if ip:
            self._render_flows(ip)
        self._update_control(next((d for d in snap["devices"]
                                   if d["ip"] == ip), None))
        self.render_adapters()
        self.render_hotspot()

    def _render_http(self):
        pass

    def render_adapters(self):
        self.tv_adapter.delete(*self.tv_adapter.get_children())
        for a in self.gw.adapters:
            ipv4 = ", ".join(a.get("ipv4") or []) or "-"
            gw = a.get("gateway") or "-"
            up = "上行" if a is self.gw.uplink else (
                "抓包网卡" if a is self.gw.capture_adapter else "")
            self.tv_adapter.insert("", "end", iid=str(a.get("ifindex") or a.get("name")),
                                   values=(a.get("display_name"), ipv4, gw,
                                           a.get("status_text") or a.get("status") or "-", up))

    def render_hotspot(self):
        # 优先用实时对象；缓存只在拿不到时兜底
        h = self.gw.hotspot or {}
        clients = h.get("clients") or []
        if not clients:
            cached = self.gw.hotspot_cached() or {}
            if cached.get("clients"):
                h = cached

        if not self.var_ssid.get() and h.get("ssid"):
            self.var_ssid.set(h["ssid"])
            self.var_pass.set(h.get("passphrase") or "")
            amap = {"Wpa2": "WPA2", "Wpa3": "WPA3", "Both": "WPA2/WPA3 混合"}
            if h.get("auth") in amap:
                self.var_auth.set(amap[h["auth"]])

        state = {"On": "已开启", "Off": "已关闭"}.get(h.get("state"), h.get("state") or "未知")
        clients = h.get("clients") or []
        self.lbl_hs.configure(
            text="%s · %s · 客户端 %d/%s · 抓包 %s"
                 % (state, h.get("ssid") or "-", len(clients),
                    h.get("maxClients", 0),
                    (self.gw.capture_adapter or {}).get("display_name", "-")))
        if hasattr(self, "lbl_clients"):
            if clients:
                self.lbl_clients.configure(
                    text="已在热点上 %d 台设备（最大 %s）" % (len(clients),
                                                         h.get("maxClients", "?")))
            else:
                self.lbl_clients.configure(
                    text="暂无设备连接（热点状态：%s）" % state)

        self.tv_clients.delete(*self.tv_clients.get_children())
        ip_by_mac = {}
        for d in self.snap.get("devices", []):
            ip_by_mac[(d.get("mac") or "").upper()] = d["ip"]
        for c in clients:
            mac = (c.get("mac") or "").upper()
            host = c.get("host", "")
            ip = ip_by_mac.get(mac, "")
            if not ip and host:
                for part in host.replace(",", " ").split():
                    if part.count(".") == 3:
                        ip = part
                        break
            model, conf = identify.identify_with_mac([host], [], [], mac)
            if model and conf and conf not in ("确定", "主机名", "MAC"):
                model = "%s（%s）" % (model, conf)
            self.tv_clients.insert("", "end", values=(ip or "-", model or "未知", host, mac))

    def apply_hotspot(self):
        ssid = self.var_ssid.get().strip() or "WLAN-Hotspot"
        pwd = self.var_pass.get()
        if len(pwd) < 8:
            messagebox.showwarning("密码太短", "Windows 热点要求密码至少 8 位")
            return
        auth = dict(AUTH_CHOICES)[self.var_auth.get()]
        band = dict(BAND_CHOICES)[self.var_band.get()]
        self.gw.hotspot_stop()
        res = self.gw.hotspot_start(ssid, pwd, auth, band)
        try:
            with open(SETTINGS, "w", encoding="utf-8") as fh:
                json.dump({"ssid": ssid, "password": pwd}, fh, ensure_ascii=False, indent=2)
        except OSError:
            pass
        if not res.get("ok"):
            messagebox.showwarning("热点启动失败", "\n".join((res.get("log") or [])[-5:]))
        self.root.after(1500, self.refresh)

    def stop_hotspot(self):
        self.gw.hotspot_stop()
        self.root.after(800, self.refresh)

    def fix_sharing(self):
        """一键修复 ICS：把选中的上行网卡设为 PUBLIC，热点网卡设为 PRIVATE。"""
        up = self.gw.uplink
        if not up:
            self.log("[修复共享] 先在上行网卡表里选一张网卡", "err")
            return
        res = apmode.fix_sharing(up.get("display_name", ""), "本地连接*")
        self.log("[修复共享] %s" % res.get("msg", ""), "ok" if res.get("ok") else "err")
        self.root.after(1200, self.refresh)

    # ==================================================================
    # 流量卡 / 限速
    # ==================================================================
    def show_float_card(self):
        import traffic_float
        if getattr(self, "_float", None) is not None:
            try:
                self._float.destroy()
            except Exception:
                pass
        self._float = traffic_float.FloatingTrafficCard(
            self.root, lambda: self.snap, lambda: self._current_ip())
        self.log("[流量卡] 已弹出（双击=跟随选中设备，右键=关闭）", "sys")

    # ------------------------------------------------------------------
    # 设备型号识别
    # ------------------------------------------------------------------
    def _model_of(self, d: dict) -> str:
        """根据 UA / 主机名 / 访问域名 推断设备型号，带 60 秒缓存。"""
        ip = d.get("ip") or ""
        cache = getattr(self, "_model_cache", None)
        if cache is None:
            cache = self._model_cache = {}
        hosts = tuple(d.get("host_names") or self._client_hosts(ip))
        key = (hosts, len(d.get("user_agents") or []),
               d.get("top_app"), len(d.get("host_domains") or []))
        hit = cache.get(ip)
        if hit and hit[0] == key and time.time() - hit[2] < 60:
            return hit[1]
        model, conf = identify.identify_with_mac(
            list(hosts), d.get("user_agents") or [],
            d.get("host_domains") or [], d.get("mac") or "")
        text = model or "未知"
        if conf and conf not in ("确定", "主机名", "MAC"):
            text = "%s（%s）" % (model, conf)
        cache[ip] = (key, text, time.time())
        return text

    def _client_hosts(self, ip: str) -> list:
        if not ip:
            return []
        for c in (self.snap.get("hotspot", {}) or {}).get("clients") or []:
            host = c.get("host") or ""
            if ip in host:
                return [host]
        return []

    def _current_ip(self) -> str:
        sel = self.tv_dev.selection()
        return sel[0] if sel else self.selected_ip

    def _update_control(self, dev):
        if not dev:
            self.lbl_limit.configure(text="")
            return
        self.lbl_limit.configure(
            text="%s（%s）累计 %s（↓%s / ↑%s）　当前 ↓%s · ↑%s%s"
                 % (dev["ip"], dev["mac"], fmt_bytes(dev.get("total", 0)),
                    fmt_bytes(dev.get("down_total", 0)), fmt_bytes(dev.get("up_total", 0)),
                    fmt_rate(dev.get("down_bps", 0)), fmt_rate(dev.get("up_bps", 0)),
                    ("　限速 %g kbps" % dev["limit_kbps"]) if dev.get("limit_kbps") else ""))
        if dev.get("limit_kbps") and not self.var_limit.get():
            self.var_limit.set(str(dev["limit_kbps"]))

    def apply_limit(self):
        ip = self._current_ip()
        if not ip:
            self.log("[限速] 先选中一台设备", "err")
            return
        try:
            kbps = float(self.var_limit.get().strip() or "0")
        except ValueError:
            self.log("[限速] 请输入数字（kbps，0=不限速）", "err")
            return
        self._set_limit(kbps)

    def _set_limit(self, kbps: float):
        ip = self._current_ip()
        if not ip:
            self.log("[限速] 先选中一台设备", "err")
            return
        res = self.gw.set_limit(ip, kbps)
        if res.get("ok"):
            self.log("[限速] %s %s" % (ip, "限速 %g kbps" % kbps if kbps else "取消限速"),
                     "ok" if kbps else "sys")
        else:
            self.log("[限速失败] %s" % (res.get("raw") or "")[:160], "err")
        self.refresh_view()

    def clear_limits(self):
        self.gw.clear_limits()
        self.log("[限速] 已清除全部限速", "sys")
        self.refresh_view()

    # ==================================================================
    def elevate(self):
        ok, msg = apmode.relaunch_elevated(sys.argv[1:])
        self.log(msg, "ok" if ok else "err")
        if ok:
            self.root.after(300, self.root.destroy)

    def on_close(self):
        try:
            self.gw.capture_stop()
        finally:
            self.root.destroy()


def run(argv=None) -> int:
    parser = argparse.ArgumentParser(description="WLAN 热点 + 流量监控")
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args(argv)
    gw = realgw.Gateway()
    if args.selftest:
        gw.refresh_adapters()
        gw.hotspot_refresh()
        print("热点:", gw.hotspot.get("state"), gw.hotspot.get("ssid"))
        gw.pick_capture_adapter()
        print("抓包网卡:", (gw.capture_adapter or {}).get("display_name"))
        print("抓包:", gw.capture_start())
        time.sleep(4)
        gw.capture_stop()
        snap = gw.snapshot()
        print("帧:", snap["capture_stats"].get("frames"), "设备:", len(snap["devices"]))
        for d in snap["devices"][:5]:
            print("  ", d["ip"], d["mac"], d["packets"], d["top_app"], d["top_what"])
        return 0
    root = tk.Tk()
    App(root, gw)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(run())
    def _render_flows_text(self, ip: str) -> str:
        flows = self.gw.analyzer.device_flows(ip) if self.gw.analyzer else []
        if not flows:
            return ""
        top = flows[:6]
        names = "、".join("%s(%s)" % (f["host"], fmt_bytes(f["bytes"])) for f in top)
        return "主要在访问 %s" % names
