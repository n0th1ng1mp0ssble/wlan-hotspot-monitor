# -*- coding: utf-8 -*-
"""渲染流量卡片：把卡片放进独立顶层窗口，按卡片精确尺寸截图。"""

import os
import sys
import tkinter as tk

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "backend"))

import traffic_card  # noqa: E402


def main():
    out = os.path.join(HERE, "traffic_card_preview.png")
    root = tk.Tk()
    root.withdraw()               # 隐藏主窗口
    top = tk.Toplevel(root)
    top.overrideredirect(True)    # 去掉标题栏，尺寸可控
    top.geometry("+40+40")
    top.configure(bg="#FFFFFF")
    pad = 16
    card = traffic_card.TrafficCard(top)
    card.place(x=pad, y=pad, width=traffic_card.TrafficCard.W,
               height=traffic_card.TrafficCard.H)
    card.update_values(12.3 * 1024 * 1024, 4.8 * 1024 * 1024)
    top.update_idletasks()
    top.update()

    w = traffic_card.TrafficCard.W + pad * 2
    h = traffic_card.TrafficCard.H + pad * 2
    top.geometry("%dx%d+40+40" % (w, h))
    top.update()

    try:
        from PIL import ImageGrab
        x, y = top.winfo_rootx(), top.winfo_rooty()
        img = ImageGrab.grab(bbox=(x, y, x + w, y + h))
        img.save(out)
        print("saved", out, img.size)
    except Exception as exc:
        print("截图失败:", exc)
    top.destroy()
    root.destroy()
    return 0


if __name__ == "__main__":
    sys.exit(main())
