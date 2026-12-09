# -*- coding: utf-8 -*-
"""WLAN 热点 + 流量监控（无门户认证）。

窗口只做三件事：
  1. 热点：SSID / 密码 / 加密 / 频段，启动停止，真实连接者
  2. 流量：每台设备访问的域名 / 平台 / 应用意图（DNS + SNI + QUIC + 明文 HTTP）
  3. 日志：每一步系统调用的原话

手机连上热点即可正常上网，不做任何认证拦截。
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

import apmode      # noqa: E402
import realgw      # noqa: E402
import traffic_card  # noqa: E402

UI_FONT = ("Microsoft YaHei UI", 9)
MONO = ("Consolas", 9)
TITLE = ("Microsoft YaHei UI", 12, "bold")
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


# ---------------------------------------------------------------------------
# 速率格式化
# ---------------------------------------------------------------------------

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

    # ------------------------------------------------------------------
    def _build(self):
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        w, h = min(1500, max(1100, sw - 80)), min(940, max(720, sh - 90))
        self.root.geometry("%dx%d+%d+%d" % (w, h, max(0, (sw - w) // 2), max(0, (sh - h) // 4)))
        self.root.title("WLAN 热点 + 流量监控")
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", font=UI_FONT)
        style.configure("Treeview", rowheight=21)
        style.configure("Treeview.Heading", font=(UI_FONT[0], 9, "bold"))

        top = ttk.Frame(self.root, padding=(10, 8, 10, 2))
        top.pack(fill="x")
        self.lbl_title = ttk.Label(top, text="WLAN 热点 + 流量监控", font=TITLE)
        self.lbl_title.pack(side="left")
        self.lbl_badge = ttk.Label(top, text="", foreground="#0a6")
        self.lbl_badge.pack(side="left", padx=12)
        ttk.Button(top, text="以管理员身份重启", command=self.elevate).pack(side="right")
        ttk.Button(top, text="浮动流量卡", command=self.show_float_card).pack(side="right", padx=6)
        self.card = traffic_card.TrafficCard(top)
        self.card.pack(side="right", padx=10)

        body = ttk.Frame(self.root, padding=(10, 4, 10, 4))
        body.pack(fill="both", expand=True)

        upper = ttk.Frame(body)
        upper.pack(fill="x")
        upper.columnconfigure(0, weight=2)
        upper.columnconfigure(1, weight=3)
        self._hotspot_panel(upper).grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self._client_panel(upper).grid(row=0, column=1, sticky="nsew")

        lower = ttk.Frame(body)
        lower.pack(fill="both", expand=True, pady=(8, 0))
        lower.columnconfigure(0, weight=1)
        lower.columnconfigure(1, weight=2)
        lower.rowconfigure(0, weight=1)
        self._device_panel(lower).grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self._flow_panel(lower).grid(row=0, column=1, sticky="nsew")

        self._control_panel(body).pack(fill="x", pady=(8, 0))
        self._http_panel(body).pack(fill="x", pady=(8, 0))
        self._log_panel(body).pack(fill="both", expand=False, pady=(6, 0))
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    # -- 热点 ------------------------------------------------------------
    def _hotspot_panel(self, parent):
        f = ttk.LabelFrame(parent, text=" 1. 热点 ", padding=6)
        row = ttk.Frame(f)
        row.pack(fill="x")
        ttk.Label(row, text="SSID").pack(side="left")
        self.var_ssid = tk.StringVar()
        ttk.Entry(row, textvariable=self.var_ssid, width=22).pack(side="left", padx=4)
        row2 = ttk.Frame(f)
        row2.pack(fill="x", pady=(4, 0))
        ttk.Label(row2, text="密码").pack(side="left")
        self.var_pass = tk.StringVar()
        ttk.Entry(row2, textvariable=self.var_pass, width=18, show="*").pack(side="left", padx=4)
        row3 = ttk.Frame(f)
        row3.pack(fill="x", pady=(4, 0))
        ttk.Label(row3, text="加密").pack(side="left")
        self.var_auth = tk.StringVar(value=AUTH_CHOICES[0][0])
        ttk.Combobox(row3, textvariable=self.var_auth, width=14, state="readonly",
                     values=[a[0] for a in AUTH_CHOICES]).pack(side="left", padx=4)
        ttk.Label(row3, text="频段").pack(side="left", padx=(8, 0))
        self.var_band = tk.StringVar(value=BAND_CHOICES[0][0])
        ttk.Combobox(row3, textvariable=self.var_band, width=9, state="readonly",
                     values=[b[0] for b in BAND_CHOICES]).pack(side="left", padx=4)
        row4 = ttk.Frame(f)
        row4.pack(fill="x", pady=(8, 0))
        ttk.Button(row4, text="应用并启动", command=self.apply_hotspot).pack(side="left")
        ttk.Button(row4, text="停止热点", command=self.stop_hotspot).pack(side="left", padx=6)
        ttk.Button(row4, text="刷新状态", command=self.refresh).pack(side="left")
        self.lbl_hs = ttk.Label(f, text="读取中…", foreground="#555", wraplength=420,
                                justify="left")
        self.lbl_hs.pack(fill="x", pady=(8, 0))
        return f

    def _client_panel(self, parent):
        f = ttk.LabelFrame(parent, text=" 2. 已连接设备（系统热点客户端） ", padding=6)
        cols = ("mac", "host", "ip")
        self.tv_clients = ttk.Treeview(f, columns=cols, show="headings", height=6,
                                       selectmode="browse")
        for c, w, t in zip(cols, (170, 220, 140), ("MAC", "主机名", "IP")):
            self.tv_clients.heading(c, text=t)
            self.tv_clients.column(c, width=w, anchor="w")
        self.tv_clients.pack(fill="both", expand=True)
        self.tv_clients.bind("<<TreeviewSelect>>", self._on_client_select)
        ttk.Label(f, text="双击设备可看它访问的域名；IP 来自抓包，MAC 来自 ARP。",
                  foreground="#777").pack(fill="x", pady=(6, 0))
        return f

    # -- 设备 ------------------------------------------------------------
    def _device_panel(self, parent):
        f = ttk.LabelFrame(parent, text=" 3. 抓包看到的设备 ", padding=6)
        cols = ("ip", "mac", "what", "down", "up", "total", "limit")
        self.tv_dev = ttk.Treeview(f, columns=cols, show="headings", height=8,
                                   selectmode="browse")
        for c, w, t in zip(cols, (105, 125, 118, 78, 78, 82, 66),
                           ("IP", "MAC", "最近在干什么", "↓下载", "↑上传", "累计", "限速")):
            self.tv_dev.heading(c, text=t)
            self.tv_dev.column(c, width=w, anchor="w" if c == "what" else "center")
        self.tv_dev.pack(fill="both", expand=True)
        self.tv_dev.bind("<<TreeviewSelect>>", self._on_device_select)
        self.lbl_dev = ttk.Label(f, text="选中一台设备，右侧显示它的域名与平台",
                                 foreground="#555", wraplength=420, justify="left")
        self.lbl_dev.pack(fill="x", pady=(6, 0))
        return f

    def _flow_panel(self, parent):
        f = ttk.LabelFrame(parent, text=" 4. 这台设备在访问什么（域名 / 平台 / 意图） ",
                           padding=6)
        cols = ("host", "plat", "app", "what", "bytes", "last")
        self.tv_flow = ttk.Treeview(f, columns=cols, show="headings", height=8,
                                    selectmode="browse")
        for c, w, t in zip(cols, (250, 90, 90, 110, 70, 80),
                           ("域名（SNI / DNS）", "平台", "应用", "行为", "字节", "最近")):
            self.tv_flow.heading(c, text=t)
            self.tv_flow.column(c, width=w, anchor="w" if c == "host" else "center")
        self.tv_flow.pack(fill="both", expand=True)
        return f

    # ------------------------------------------------------------------
    # 限速与用量
    # ------------------------------------------------------------------
    def _control_panel(self, parent):
        f = ttk.LabelFrame(parent, text=" 5. 设备控制（限速 / 用量） ", padding=6)
        row = ttk.Frame(f)
        row.pack(fill="x")
        self.lbl_ctl = ttk.Label(f, text="先在上面选一台设备", foreground="#555",
                                 wraplength=430, justify="left")
        self.lbl_ctl.pack(fill="x", pady=(0, 6))
        r2 = ttk.Frame(f)
        r2.pack(fill="x")
        ttk.Label(r2, text="限速").pack(side="left")
        self.var_limit = tk.StringVar(value="")
        ttk.Entry(r2, textvariable=self.var_limit, width=10).pack(side="left", padx=4)
        ttk.Label(r2, text="kbps（0=不限速）").pack(side="left")
        r3 = ttk.Frame(f)
        r3.pack(fill="x", pady=(6, 0))
        ttk.Button(r3, text="应用限速", command=self.apply_limit).pack(side="left")
        ttk.Button(r3, text="取消限速", command=lambda: self._set_limit(0)).pack(
            side="left", padx=6)
        ttk.Button(r3, text="全部取消", command=self.clear_limits).pack(side="left")
        self.lbl_limit = ttk.Label(f, text="", foreground="#0a6", wraplength=430,
                                   justify="left")
        self.lbl_limit.pack(fill="x", pady=(6, 0))
        return f

    def _update_control(self, dev):
        if not dev:
            self.lbl_ctl.configure(text="先在上面选一台设备")
            self.lbl_limit.configure(text="")
            return
        total = dev.get("total", 0)
        self.lbl_ctl.configure(
            text="设备 %s（%s）\n累计用量 %s（下载 %s / 上传 %s）\n当前 下载 %s · 上传 %s%s"
                 % (dev["ip"], dev["mac"], fmt_bytes(total),
                    fmt_bytes(dev.get("down_total", 0)), fmt_bytes(dev.get("up_total", 0)),
                    fmt_rate(dev.get("down_bps", 0)), fmt_rate(dev.get("up_bps", 0)),
                    ("　限速 %g kbps" % dev["limit_kbps"]) if dev.get("limit_kbps") else ""))
        if dev.get("limit_kbps") and not self.var_limit.get():
            self.var_limit.set(str(dev["limit_kbps"]))

    # -- 明文 HTTP -------------------------------------------------------
    def _http_panel(self, parent):
        f = ttk.LabelFrame(parent, text=" 5. 明文 HTTP（只对 HTTP 可见；HTTPS 只能看到域名） ",
                           padding=4)
        self.txt_http = tk.Text(f, height=5, font=MONO, wrap="none", bg="#0d1728", fg="#dbe7f5")
        sb = ttk.Scrollbar(f, orient="vertical", command=self.txt_http.yview)
        self.txt_http.configure(yscrollcommand=sb.set)
        self.txt_http.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        return f

    def _log_panel(self, parent):
        f = ttk.LabelFrame(parent, text=" 6. 日志 ", padding=4)
        self.txt_log = tk.Text(f, height=7, font=MONO, wrap="none", bg="#0b1220", fg="#cfe3ff")
        sb = ttk.Scrollbar(f, orient="vertical", command=self.txt_log.yview)
        self.txt_log.configure(yscrollcommand=sb.set)
        self.txt_log.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.txt_log.tag_configure("err", foreground="#ff8080")
        self.txt_log.tag_configure("ok", foreground="#7dff9b")
        self.txt_log.tag_configure("sys", foreground="#ffd479")
        return f

    # ------------------------------------------------------------------
    def log(self, text: str, tag: str = "") -> None:
        if not hasattr(self, "txt_log"):
            return
        self.txt_log.insert("end", time.strftime("%H:%M:%S ") + text.rstrip() + "\n",
                            (tag,) if tag else ())
        self.txt_log.see("end")

    def _boot(self):
        self.refresh()

    def refresh(self):
        self.gw.refresh_adapters()
        self.gw.hotspot_refresh()
        self.gw.pick_capture_adapter()
        if not self.gw.running:
            res = self.gw.capture_start()
            self.log("[抓包] %s" % (res.get("msg") or res.get("error")),
                     "ok" if res.get("ok") else "err")
        self.render_hotspot()

    def render_hotspot(self):
        h = self.gw.hotspot
        if not self.var_ssid.get() and h.get("ssid"):
            self.var_ssid.set(h["ssid"])
            self.var_pass.set(h.get("passphrase") or "")
            if h.get("auth") == "Wpa3":
                self.var_auth.set("WPA3")
            elif h.get("auth") == "Both":
                self.var_auth.set("WPA2/WPA3 混合")
        state = {"On": "已开启", "Off": "已关闭"}.get(h.get("state"), h.get("state") or "未知")
        self.lbl_hs.configure(
            text="状态：%s\nSSID：%s\n加密：%s  ·  频段：%s\n客户端：%s / %s\n抓包网卡：%s"
                 % (state, h.get("ssid") or "-",
                    {"Wpa2": "WPA2", "Wpa3": "WPA3", "Both": "WPA2/WPA3"}.get(
                        h.get("auth"), h.get("auth") or "-"),
                    {"FiveGigahertz": "5 GHz", "TwoPointFourGigahertz": "2.4 GHz"}.get(
                        h.get("band"), h.get("band") or "-"),
                    h.get("clientCount", 0), h.get("maxClients", 0),
                    (self.gw.capture_adapter or {}).get("display_name", "-")))
        self.tv_clients.delete(*self.tv_clients.get_children())
        ip_by_mac = {}
        for d in self.snap.get("devices", []):
            ip_by_mac[(d.get("mac") or "").upper()] = d["ip"]
        for c in h.get("clients") or []:
            mac = (c.get("mac") or "").upper()
            host = c.get("host", "")
            ip = ip_by_mac.get(mac, "")
            if not ip and host:
                for part in host.replace(",", " ").split():
                    if part.count(".") == 3 and all(x.isdigit() for x in part.split(".")[:1] if x):
                        ip = part
                        break
            self.tv_clients.insert("", "end", values=(mac, host, ip))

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

    def _current_ip(self) -> str:
        sel = self.tv_dev.selection()
        return sel[0] if sel else self.selected_ip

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
            self.log("[限速] %s 已%s" % (ip, "限速 %g kbps" % kbps if kbps else "取消限速"),
                     "ok" if kbps else "sys")
            if hasattr(self, "lbl_limit"):
                self.lbl_limit.configure(
                    text="%s：%s（Windows QoS 只整形设备上行）"
                         % (ip, ("限速 %g kbps" % kbps) if kbps else "不限速"))
        else:
            raw = (res.get("raw") or "")[:120]
            self.log("[限速失败] %s" % raw, "err")
            if hasattr(self, "lbl_limit"):
                self.lbl_limit.configure(text="限速失败：%s" % raw)
        self.refresh_view()

    def clear_limits(self):
        self.gw.clear_limits()
        self.log("[限速] 已清除全部限速", "sys")
        self.refresh_view()

    # -- 定时刷新 --------------------------------------------------------
    def _tick(self):
        try:
            self.refresh_view()
        except Exception as exc:
            self.log("刷新异常: %s" % exc, "err")
        self.root.after(1500, self._tick)

    def refresh_view(self):
        snap = self.gw.snapshot()
        self.snap = snap
        sel = self.tv_dev.selection()
        self.tv_dev.delete(*self.tv_dev.get_children())
        for d in snap["devices"]:
            if not d.get("online") and not d.get("hosts"):
                continue
            what = d.get("top_what") or "（未识别）"
            if d.get("top_app"):
                what = "%s · %s" % (d["top_app"], d["top_what"])
            self.tv_dev.insert("", "end", iid=d["ip"], values=(
                d["ip"], d["mac"], what,
                fmt_rate(d.get("down_bps", 0)), fmt_rate(d.get("up_bps", 0)),
                fmt_bytes(d.get("total", 0))))
        if sel and sel[0] in self.tv_dev.get_children():
            self.tv_dev.selection_set(sel[0])
        st = snap["capture_stats"]
        self.lbl_badge.configure(
            text="抓包 %s · 帧 %s · 包 %s · 设备 %d · %s"
                 % ("运行中" if snap["running"] else "已停止", st.get("frames", 0),
                    snap.get("packets", 0), len(snap["devices"]),
                    "管理员" if snap["admin"] else "普通权限"))
        if self.selected_ip:
            self._render_flows(self.selected_ip)
        dev_sel = self._current_ip()
        dev = next((d for d in snap["devices"] if d["ip"] == dev_sel), None)
        self._update_control(dev)
        self._render_http()
        self.render_hotspot()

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
        ip = str(self.tv_clients.item(sel[0], "values")[2])
        if ip and self.tv_dev.exists(ip):
            self.tv_dev.selection_set(ip)
            self.selected_ip = ip
            self._render_flows(ip)

    def _render_flows(self, ip: str):
        self.tv_flow.delete(*self.tv_flow.get_children())
        flows = self.gw.analyzer.device_flows(ip) if self.gw.analyzer else []
        for f in flows:
            self.tv_flow.insert("", "end", values=(
                f["host"], f["platform"], f["app"] or "-", f["what"] or "-",
                fmt_bytes(f["bytes"]), fmt_ago(f["last"])))
        self.lbl_dev.configure(text="归纳：%s" % self.gw.device_summary(ip))

    def _render_http(self):
        lines = []
        for h in self.snap.get("plain_http", [])[-30:]:
            when = time.strftime("%H:%M:%S", time.localtime(h["ts"]))
            lines.append("%s %-15s %-28s %s" % (when, h["ip"], h["host"][:28],
                                                h["line"][:80]))
            if h.get("ua"):
                lines.append("            UA: %s" % h["ua"][:110])
        self.txt_http.delete("1.0", "end")
        self.txt_http.insert("1.0", "\n".join(lines[-25:]) or
                             "（暂无明文 HTTP；HTTPS 只在上方显示域名和平台）")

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
