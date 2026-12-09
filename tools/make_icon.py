# -*- coding: utf-8 -*-
"""生成程序图标 app.ico（深绿环形 + 白色缺口，呼应流量卡片配色）。"""

import os

from PIL import Image, ImageDraw

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(BASE, "app.ico")

BG = (11, 92, 75)       # 深绿
FG = (168, 195, 188)    # 灰绿
WHITE = (245, 247, 246)


def draw(size: int) -> Image.Image:
    s = size * 4           # 超采样后缩放，边缘更平滑
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pad = int(s * 0.06)
    d.rounded_rectangle([pad, pad, s - pad, s - pad], radius=int(s * 0.22), fill=WHITE)
    # 外环
    r = int(s * 0.30)
    cx = cy = s // 2
    box = [cx - r, cy - r, cx + r, cy + r]
    w = max(2, int(s * 0.10))
    d.arc(box, start=-50, end=200, fill=BG, width=w)
    d.arc(box, start=205, end=305, fill=FG, width=w)
    # 中心箭头（上传/下载的抽象）
    ah = int(s * 0.13)
    d.line([cx, cy - ah, cx, cy + ah], fill=BG, width=max(2, int(s * 0.045)))
    d.polygon([(cx, cy - ah - int(s * 0.045)),
               (cx - int(s * 0.055), cy - ah + int(s * 0.02)),
               (cx + int(s * 0.055), cy - ah + int(s * 0.02))], fill=BG)
    return img.resize((size, size), Image.LANCZOS)


def main():
    sizes = (16, 24, 32, 48, 64, 128, 256)
    imgs = [draw(x) for x in sizes]
    imgs[0].save(OUT, format="ICO", sizes=[(x, x) for x in sizes],
                 append_images=imgs[1:])
    # 同时导出 PNG 用于 README
    draw(256).save(os.path.join(BASE, "app_icon.png"))
    print("生成:", OUT, os.path.getsize(OUT), "bytes")
    print("生成:", os.path.join(BASE, "app_icon.png"))


if __name__ == "__main__":
    main()
