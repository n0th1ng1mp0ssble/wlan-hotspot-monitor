# -*- coding: utf-8 -*-
"""WLAN 热点 + 流量监控 —— 原生窗口入口（tkinter，不依赖浏览器）。

运行方式（任选其一）：

    python portal.py
    双击 run.bat
    双击 dist\\WLAN-Monitor\\WLAN-Monitor.exe   （打包版，会自动请求管理员权限）

窗口说明：
  * 顶部：运行状态、抓包统计、流量统计卡片
  * 1. 热点：SSID / 密码 / 加密 / 频段，启动停止，真实连接者
  * 2. 已连接设备：系统热点报告的客户端（MAC / 主机名 / IP）
  * 3. 抓包看到的设备：每台设备的下载/上传速率、累计用量、限速
  * 4. 这台设备在访问什么：域名（SNI/DNS/QUIC）、平台、应用、行为
  * 5. 设备控制：限速（kbps）与用量
  * 6. 明文 HTTP / 7. 日志
"""

from __future__ import annotations

import ctypes
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def _setup_path():
    """源码运行时加 backend；打包后模块已在 sys._MEIPASS / 根目录，无需额外路径。"""
    if getattr(sys, "frozen", False):
        # PyInstaller：模块被收集到 _internal，导入时直接用，不用改 path
        return
    backend = os.path.join(HERE, "backend")
    if backend not in sys.path:
        sys.path.insert(0, backend)


_setup_path()


def _enable_dpi_awareness():
    if os.name != "nt":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def _report_crash(exc: BaseException):
    """打包成 windowed 后没有控制台，把崩溃信息写到文件并弹窗提示。"""
    import traceback
    text = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    path = os.path.join(os.path.dirname(os.path.abspath(
        sys.executable if getattr(sys, "frozen", False) else __file__)), "crash.log")
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    except OSError:
        pass
    try:
        import tkinter.messagebox as mb
        mb.showerror("启动失败", "详细错误已写入：\n%s\n\n%s"
                     % (path, text.splitlines()[-1] if text.splitlines() else ""))
    except Exception:
        pass


def _ensure_admin() -> bool:
    """没管理员权限就自己请求提权（打包后 exe 不带 uac-admin 清单，避免无法启动）。

    返回 True 表示已经以管理员运行，可以继续；
    返回 False 表示已发起提权，本进程应退出。
    """
    try:
        is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return True
    if is_admin:
        return True
    if getattr(sys, "frozen", False):
        exe = sys.executable
        args = ""
        workdir = os.path.dirname(exe)
    else:
        exe = sys.executable
        args = '"%s"' % os.path.abspath(__file__)
        workdir = HERE
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, args, workdir, 1)
    except Exception:
        return True
    return rc <= 32     # 提权失败（用户取消）时也继续，只是功能受限


def run(argv=None) -> int:
    _enable_dpi_awareness()
    if not _ensure_admin():
        return 0        # 已请求提权，交给新进程
    import appwin
    return appwin.run(argv)


if __name__ == "__main__":
    try:
        sys.exit(run(sys.argv[1:]))
    except SystemExit:
        raise
    except BaseException as exc:      # noqa: BLE001
        _report_crash(exc)
        sys.exit(1)
