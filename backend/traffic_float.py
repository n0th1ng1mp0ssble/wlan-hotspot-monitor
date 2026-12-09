# -*- coding: utf-8 -*-
"""流量统计浮动卡片：独立置顶小窗，显示当前选中设备（或全部设备）的上传/下载用量。

数据来源：Gateway.snapshot() 里每台设备的 up_bps / down_bps / up_total / down_total。
默认显示「全部设备合计」，双击可跟随主窗口选中的设备。
"""

from __future__ import annotations

import tkinter as tk

import traffic_card


class FloatingTrafficCard(tk.Toplevel):
    def __init__(self, master, get_snapshot, get_selected_ip=None):
        super().__init__(master)
        self.gw_snapshot = get_snapshot
        self.get_selected_ip = get_selected_ip
        self.follow_device = False
        self.overrideredirect(True)          # 无边框，像手机小组件
        self.attributes("-topmost", True)
        self.configure(bg="#FFFFFF")
        self.geometry("332x300+%d+%d" % (
            max(0, self.winfo_screenwidth() - 372), 80))
        pad = 16
        self.card = traffic_card.TrafficCard(self)
        self.card.place(x=pad, y=pad, width=traffic_card.TrafficCard.W,
                        height=traffic_card.TrafficCard.H)
        self._bind_drag()
        self.after(700, self._tick)

    # ------------------------------------------------------------------
    def _bind_drag(self):
        self.card.canvas.bind("<Button-1>", self._start_drag)
        self.card.canvas.bind("<B1-Motion>", self._on_drag)
        self.card.canvas.bind("<Double-Button-1>", self._toggle_follow)
        # 右键关闭
        self.card.canvas.bind("<Button-3>", lambda e: self.destroy())

    def _start_drag(self, event):
        self._dx, self._dy = event.x_root - self.winfo_rootx(), event.y_root - self.winfo_rooty()

    def _on_drag(self, event):
        self.geometry("+%d+%d" % (event.x_root - self._dx, event.y_root - self._dy))

    def _toggle_follow(self, _event=None):
        self.follow_device = not self.follow_device
        self.card.title = "流量统计（当前设备）" if self.follow_device else "流量统计"
        self._tick(force=True)

    # ------------------------------------------------------------------
    def _tick(self, force: bool = False):
        try:
            snap = self.gw_snapshot() or {}
            devices = snap.get("devices", [])
            if self.follow_device and self.get_selected_ip:
                ip = self.get_selected_ip()
                devices = [d for d in devices if d.get("ip") == ip]
            up = sum(float(d.get("up_total") or 0) for d in devices)
            down = sum(float(d.get("down_total") or 0) for d in devices)
            self.card.update_values(up, down)
        except Exception:
            pass
        self.after(1200, self._tick)
