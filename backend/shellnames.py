# -*- coding: utf-8 -*-
"""用 Shell 名称空间取网卡名，保证和「网络连接」里显示的名称一字不差。

**已经实测：这个路径在本机被策略拦住**（`SHParseDisplayName("::{7007ACC7-…}")`
返回 0x80070002，连 `::{20D04FE0-…}` 也解析不出），所以它只是“锦上添花”：
成功就把 Windows 界面名覆盖到 ipconfig 的别名上，失败返回空列表，
调用方继续用 ipconfig 的解析结果，功能不受影响。保留这段代码是为了在
不受策略限制的机器上能拿到 `ethernet_32770` 这种按名操作需要的钥匙。
"""

from __future__ import annotations

import ctypes
import os
import uuid

NET_FOLDER_CLSID = "{7007ACC7-3202-11D1-AAD2-00805FC1270E}"
FOLDERID_NETWORK_CONNECTIONS = "{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}"
IID_IShellFolder = "{000214E6-0000-0000-C000-000000000046}"
SIGDN_NORMALDISPLAY = 0
SIGDN_PARENTRELATIVEPARSING = 0x80018001
SHCONTF_FOLDERS = 0x20
SHCONTF_NONFOLDERS = 0x40
HRESULT = ctypes.c_long


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_ulong),
        ("Data2", ctypes.c_ushort),
        ("Data3", ctypes.c_ushort),
        ("Data4", ctypes.c_ubyte * 8),
    ]


def _guid(text: str) -> GUID:
    g = GUID()
    u = uuid.UUID(text)
    g.Data1 = u.time_low
    g.Data2 = u.time_mid
    g.Data3 = u.time_hi_version
    for i, b in enumerate(u.bytes[8:]):
        g.Data4[i] = b
    return g


def _vcall(ptr, idx, restype, argtypes, *args):
    pp = ctypes.cast(ptr, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))
    fn = ctypes.WINFUNCTYPE(restype, *argtypes)(pp[0][idx])
    return fn(*args)


def enumerate_adapters() -> tuple:
    """返回 ([(显示名, 解析名), ...], 错误文本)。"""
    if os.name != "nt":
        return [], "非 Windows"
    try:
        ctypes.windll.ole32.CoInitializeEx(None, 2)
    except Exception:
        pass
    items, err = _via_parse()
    if items:
        return items, ""
    items2, err2 = _via_known_folder()
    if items2:
        return items2, ""
    return [], err or err2


def _via_parse():
    try:
        pidl = ctypes.c_void_p()
        hr = ctypes.windll.shell32.SHParseDisplayName(
            ctypes.c_wchar_p(NET_FOLDER_CLSID), None, ctypes.byref(pidl), 0, None)
        if hr != 0:
            return [], "SHParseDisplayName hr=0x%08X" % (hr & 0xFFFFFFFF)
        return _enum(pidl)
    except Exception as exc:
        return [], "Shell 枚举异常: %s" % exc


def _via_known_folder():
    try:
        g = _guid(FOLDERID_NETWORK_CONNECTIONS)
        pidl = ctypes.c_void_p()
        hr = ctypes.windll.shell32.SHGetKnownFolderIDList(ctypes.byref(g), 0, None, ctypes.byref(pidl))
        if hr != 0 or not pidl:
            return [], "SHGetKnownFolderIDList hr=0x%08X" % (hr & 0xFFFFFFFF)
        return _enum(pidl)
    except Exception as exc:
        return [], "KnownFolder 异常: %s" % exc


def _enum(pidl):
    shell32 = ctypes.windll.shell32
    ole32 = ctypes.windll.ole32
    desktop = ctypes.c_void_p()
    if shell32.SHGetDesktopFolder(ctypes.byref(desktop)) != 0 or not desktop:
        return [], "SHGetDesktopFolder 失败"
    folder = ctypes.c_void_p()
    iid = _guid(IID_IShellFolder)
    hr = _vcall(desktop, 3, HRESULT,
                [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                 ctypes.POINTER(GUID), ctypes.POINTER(ctypes.c_void_p)],
                desktop, pidl, None, ctypes.byref(iid), ctypes.byref(folder))
    if hr < 0 or not folder:
        return [], "BindToObject hr=0x%08X" % (hr & 0xFFFFFFFF)
    enum = ctypes.c_void_p()
    hr = _vcall(folder, 8, HRESULT,
                [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)],
                folder, None, ctypes.c_uint32(SHCONTF_FOLDERS | SHCONTF_NONFOLDERS),
                ctypes.byref(enum))
    if hr < 0 or not enum:
        return [], "EnumObjects hr=0x%08X" % (hr & 0xFFFFFFFF)
    items = []
    while True:
        child = ctypes.c_void_p()
        fetched = ctypes.c_ulong(0)
        hr = _vcall(enum, 3, HRESULT,
                    [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_void_p),
                     ctypes.POINTER(ctypes.c_ulong)],
                    enum, 1, ctypes.byref(child), ctypes.byref(fetched))
        if hr < 0 or not fetched.value or not child:
            break
        name = _name(folder, child, SIGDN_NORMALDISPLAY)
        parse = _name(folder, child, SIGDN_PARENTRELATIVEPARSING)
        if name:
            items.append((name, parse or ""))
        try:
            ole32.CoTaskMemFree(child)
        except Exception:
            pass
    return items, ""


def _name(folder, pidl, sigdn) -> str:
    out = ctypes.c_void_p()
    try:
        hr = _vcall(folder, 11, HRESULT,
                    [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
                     ctypes.POINTER(ctypes.c_void_p)],
                    folder, pidl, ctypes.c_uint32(sigdn), ctypes.byref(out))
        return ctypes.wstring_at(out) or "" if hr >= 0 and out else ""
    except Exception:
        return ""


def status() -> dict:
    items, err = enumerate_adapters()
    return {"ok": not err, "error": err, "count": len(items),
            "names": [n for n, _ in items]}
