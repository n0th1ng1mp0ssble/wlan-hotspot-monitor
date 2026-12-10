# -*- coding: utf-8 -*-
"""把当前窗口截图保存为 preview.png（用于确认布局）。"""

import os
import sys
import tkinter as tk

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "backend"))

import appwin    # noqa: E402
import realgw    # noqa: E402

OUT = os.path.join(HERE, "preview.png")


def main():
    gw = realgw.Gateway()
    root = tk.Tk()
    app = appwin.App(root, gw)
    root.update()

    def shot():
        root.update()
        try:
            from PIL import ImageGrab
            x, y = root.winfo_rootx(), root.winfo_rooty()
            w, h = root.winfo_width(), root.winfo_height()
            root.lift()
            root.attributes("-topmost", True)
            root.update()
            img = ImageGrab.grab(bbox=(x, y, x + w, y + h))
            img.save(OUT)
            print("saved", OUT, img.size)
        except Exception as exc:
            print("截图失败:", exc)
        gw.capture_stop()
        root.destroy()

    root.after(6000, shot)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
