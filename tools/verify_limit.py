# -*- coding: utf-8 -*-
"""管理员会话里完整验证限速：创建 500 -> 读回 500 -> 改 2000 -> 读回 -> 取消。"""

import os
import sys
import time

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "backend"))

import limit  # noqa: E402

TARGET = "192.168.137.183"


def main():
    print("admin:", limit.is_admin(), flush=True)
    print("available:", limit.available(), flush=True)
    print("start:", limit.list_limits(), flush=True)

    r = limit.limit(TARGET, 500)
    print("set 500:", r, flush=True)
    time.sleep(0.8)
    print("readback:", limit.list_limits(), flush=True)

    r2 = limit.limit(TARGET, 2000)
    print("set 2000:", r2, flush=True)
    time.sleep(0.8)
    print("readback2:", limit.list_limits(), flush=True)

    r3 = limit.limit(TARGET, 0)
    print("clear:", r3, flush=True)
    time.sleep(0.8)
    print("final:", limit.list_limits(), flush=True)
    print("cache file:", limit.CACHE, os.path.exists(limit.CACHE), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
