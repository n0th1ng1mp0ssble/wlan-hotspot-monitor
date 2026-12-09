# -*- coding: utf-8 -*-
"""流量统计卡片：环形图 + 图例 + 上下箭头数值（照图 1 的样式）。

纯 tkinter Canvas 绘制，不依赖第三方绘图库：

  ┌─────────────────────────────┐
  │ ⟳ 流量统计          ▬ 上传  │
  │   ╭──╮    ╭──╮      ▬ 下载  │
  │  │    │  │    │             │
  │   ╰──╯    ╰──╯              │
  │ ↑ 12.30            MB       │
  │ ↓ 4.80             MB       │
  └─────────────────────────────┘
"""

from __future__ import annotations

import math
import tkinter as tk
from tkinter import ttk

# 配色（取自参考图）
BG = "#F5F7F6"
BORDER = "#E3E8E6"
CARD_TITLE = "#2F3B38"
UP_COLOR = "#0B5C4B"        # 深绿：上传
DOWN_COLOR = "#A8C3BC"      # 灰绿：下载
MUTED = "#7A8A86"


def fmt_split(n: float) -> tuple:
    """把字节数拆成 (数值, 单位)，和参考图的排版一致（数字在左，单位在右）。"""
    n = float(n or 0)
    units = ("B", "KB", "MB", "GB", "TB")
    i = 0
    while n >= 1024 and i < len(units) - 1:
        n /= 1024.0
        i += 1
    if i == 0:
        return "%.0f" % n, units[i]
    return "%.2f" % n, units[i]


class TrafficCard(tk.Frame):
    """固定尺寸的流量统计卡片，update(up_bytes, down_bytes) 刷新。"""

    W = 300
    H = 268

    def __init__(self, parent, title="流量统计"):
        super().__init__(parent, bg=BG, highlightbackground=BORDER,
                         highlightthickness=1, bd=0)
        self.title = title
        self.up = 0.0
        self.down = 0.0
        self._build()

    # ------------------------------------------------------------------
    def _build(self):
        self.configure(width=self.W, height=self.H)
        self.pack_propagate(False)
        self.canvas = tk.Canvas(self, width=self.W, height=self.H, bg=BG,
                                highlightthickness=0)
        self.canvas.pack(fill="both", expand=True)
        self._draw_static()

    def _font(self, size, bold=False):
        fam = "Microsoft YaHei UI"
        return (fam, size, "bold") if bold else (fam, size)

    def _draw_static(self):
        c = self.canvas
        c.delete("all")
        # 标题行：环形箭头图标 + 文本
        c.create_oval(22, 24, 40, 42, outline=CARD_TITLE, width=2.4)
        c.create_arc(22, 24, 40, 42, start=40, extent=70, style="arc",
                     outline=BG, width=3)
        c.create_text(50, 33, text=self.title, anchor="w",
                      font=self._font(15, True), fill=CARD_TITLE)
        # 图例
        c.create_rounded = None  # 占位（Canvas 无圆角矩形）
        self._legend(214, 26, UP_COLOR, "上传")
        self._legend(214, 50, DOWN_COLOR, "下载")
        self._ring()
        self._values()

    def _legend(self, x, y, color, text):
        c = self.canvas
        c.create_line(x, y, x + 26, y, fill=color, width=9,
                      capstyle="round")
        c.create_text(x + 34, y, text=text, anchor="w",
                      font=self._font(13), fill=CARD_TITLE)

    def _ring(self):
        """两段圆弧：上传深绿 + 下载灰绿，中间留白。"""
        c = self.canvas
        cx, cy, r = 92, 134, 62
        total = self.up + self.down
        if total <= 0:
            up_frac = 0.5
        else:
            up_frac = self.up / total
        # 下载（灰绿）从 90° 顺时针
        down_extent = 360 * (1 - up_frac)
        c.create_arc(cx - r, cy - r, cx + r, cy + r, start=90,
                     extent=-down_extent, style="arc", outline=DOWN_COLOR,
                     width=17)
        if down_extent < 359.5:
            c.create_arc(cx - r, cy - r, cx + r, cy + r, start=90 - down_extent,
                         extent=-360 * up_frac, style="arc", outline=UP_COLOR,
                         width=17)
        else:
            c.create_oval(cx - r, cy - r, cx + r, cy + r, outline=DOWN_COLOR,
                          width=17)

    def _values(self):
        c = self.canvas
        up_num, up_unit = fmt_split(self.up)
        dn_num, dn_unit = fmt_split(self.down)
        # 上传
        c.create_text(28, 224, text="↑", anchor="w", font=self._font(15, True),
                      fill=UP_COLOR)
        c.create_text(56, 224, text=up_num, anchor="w", font=self._font(15),
                      fill=CARD_TITLE)
        c.create_text(276, 224, text=up_unit, anchor="e", font=self._font(13),
                      fill=MUTED)
        # 下载
        c.create_text(28, 248, text="↓", anchor="w", font=self._font(15, True),
                      fill=DOWN_COLOR)
        c.create_text(56, 248, text=dn_num, anchor="w", font=self._font(15),
                      fill=CARD_TITLE)
        c.create_text(276, 248, text=dn_unit, anchor="e", font=self._font(13),
                      fill=MUTED)

    # ------------------------------------------------------------------
    def update_values(self, up: float, down: float) -> None:
        self.up = float(up or 0)
        self.down = float(down or 0)
        self._draw_static()
