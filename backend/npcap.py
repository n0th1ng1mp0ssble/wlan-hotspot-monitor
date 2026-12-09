# -*- coding: utf-8 -*-
"""真实抓包（Npcap，pcap_loop 回调方式）。

本机实测：Npcap 1.90 + Python ctypes 下 `pcap_next_ex` 写的 pcap_pkthdr
会被忽略（caplen 恒为 0），而 `pcap_loop` + 回调能正确拿到包头：
  +0  ts_sec / +4 ts_usec / +8 caplen / +12 len
因此这里统一用 pcap_loop + WINFUNCTYPE 回调，回调里把帧拷进队列。

    is_available() -> (bool, 原因)
    list_devices() -> [(设备名, 描述)]
    start(adapter, bpf) -> (bool, 消息)
    drain(n) / stop() / get_sniffer() / status()

只读：只抓包，不注入、不改写、不伪造。
"""

from __future__ import annotations

import ctypes
import os
import threading
import time

_lock = threading.Lock()
_dll = None

CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)


def _load():
    global _dll
    if _dll is not None:
        return _dll
    if os.name != "nt":
        raise OSError("仅 Windows 支持 Npcap")
    root = os.environ.get("SystemRoot", r"C:\Windows")
    tried = []
    dll = None
    for path in (os.path.join(root, "System32", "Npcap", "wpcap.dll"),
                 os.path.join(root, "System32", "wpcap.dll"),
                 "wpcap.dll"):
        try:
            dll = ctypes.WinDLL(path)
            break
        except OSError as exc:
            tried.append(str(exc))
    if dll is None:
        raise OSError("找不到 wpcap.dll，请安装 Npcap：https://npcap.com/#download "
                      "（建议勾选 WinPcap API-compatible Mode）")

    dll.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p]
    dll.pcap_findalldevs.restype = ctypes.c_int
    dll.pcap_freealldevs.argtypes = [ctypes.c_void_p]
    dll.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int,
                                   ctypes.c_int, ctypes.c_char_p]
    dll.pcap_open_live.restype = ctypes.c_void_p
    dll.pcap_compile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p,
                                 ctypes.c_int, ctypes.c_uint]
    dll.pcap_compile.restype = ctypes.c_int
    dll.pcap_setfilter.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    dll.pcap_setfilter.restype = ctypes.c_int
    dll.pcap_loop.argtypes = [ctypes.c_void_p, ctypes.c_int, CALLBACK, ctypes.c_void_p]
    dll.pcap_loop.restype = ctypes.c_int
    dll.pcap_breakloop.argtypes = [ctypes.c_void_p]
    dll.pcap_breakloop.restype = None
    dll.pcap_geterr.argtypes = [ctypes.c_void_p]
    dll.pcap_geterr.restype = ctypes.c_char_p
    dll.pcap_datalink.argtypes = [ctypes.c_void_p]
    dll.pcap_datalink.restype = ctypes.c_int
    dll.pcap_close.argtypes = [ctypes.c_void_p]
    dll.pcap_close.restype = None
    _dll = dll
    return dll


def is_available() -> tuple:
    try:
        _load()
        return True, "Npcap 已就绪"
    except OSError as exc:
        return False, str(exc)


def list_devices() -> list:
    dll = _load()
    out = []
    alldevs = ctypes.c_void_p()
    errbuf = ctypes.create_string_buffer(256)
    if dll.pcap_findalldevs(ctypes.byref(alldevs), errbuf) != 0:
        return out
    try:
        node = alldevs.value
        while node:
            name = ctypes.cast(node + 8, ctypes.POINTER(ctypes.c_char_p))[0] or b""
            desc = ctypes.cast(node + 16, ctypes.POINTER(ctypes.c_char_p))[0] or b""
            nxt = ctypes.cast(node, ctypes.POINTER(ctypes.c_void_p))[0]
            out.append((name.decode("utf-8", "replace"), desc.decode("utf-8", "replace")))
            node = nxt
    finally:
        dll.pcap_freealldevs(ctypes.c_void_p(alldevs.value))
    return out


def match_device(adapter: dict) -> str:
    want = (adapter.get("description") or adapter.get("name") or "").strip().lower()
    devs = list_devices()
    if want:
        for name, desc in devs:
            if want == desc.lower() or want in desc.lower():
                return name
    if want:
        for name, desc in devs:
            if want in name.lower():
                return name
    return ""


class Sniffer:
    def __init__(self, adapter: dict, bpf: str = ""):
        self.adapter = adapter or {}
        self.bpf = bpf
        self.queue = []
        self.lock = threading.Lock()
        self.stop_flag = False
        self.error = ""
        self.device = ""
        self.handle = None
        self.thread = None
        self.raw = 0
        self.kept = 0
        self.bytes = 0
        self.since = time.time()
        self.linktype = -1
        self._cb = None

    # ------------------------------------------------------------------
    def open(self) -> tuple:
        try:
            dll = _load()
        except OSError as exc:
            return False, str(exc)
        self.device = match_device(self.adapter)
        if not self.device:
            names = [d for _n, d in list_devices()]
            return False, ("Npcap 里找不到「%s」。可用网卡：%s"
                           % (self.adapter.get("name"), "；".join(names[:10])))
        errbuf = ctypes.create_string_buffer(1024)
        handle = dll.pcap_open_live(self.device.encode("utf-8"), 65535, 1, 100, errbuf)
        if not handle:
            return False, "pcap_open_live 失败：%s" % errbuf.value.decode("utf-8", "replace")
        if self.bpf:
            prog = ctypes.create_string_buffer(8192)
            if dll.pcap_compile(ctypes.c_void_p(handle), ctypes.byref(prog),
                                self.bpf.encode(), 1, 0xFFFFFFFF) == 0:
                dll.pcap_setfilter(ctypes.c_void_p(handle), ctypes.byref(prog))
            else:
                self.bpf_note = "过滤器编译失败，改为全量抓取"
        self.handle = handle
        self.linktype = dll.pcap_datalink(ctypes.c_void_p(handle))
        self._cb = self._make_callback()
        self.thread = threading.Thread(target=self._loop, name="npcap", daemon=True)
        self.thread.start()
        return True, "抓包中：%s（混杂模式%s）" % (
            self.adapter.get("display_name") or self.adapter.get("name"),
            "，过滤器 " + self.bpf if self.bpf else "")

    def _make_callback(self):
        owner = self

        @CALLBACK
        def on_packet(user, hdr, data):
            try:
                head = ctypes.string_at(hdr, 16)
                caplen = int.from_bytes(head[8:12], "little")
                if caplen <= 0 or not data:
                    return
                frame = ctypes.string_at(data, min(caplen, 65535))
                owner.raw += 1
                owner.bytes += len(frame)
                with owner.lock:
                    owner.queue.append(frame)
                    if len(owner.queue) > 10000:
                        del owner.queue[:5000]
            except Exception as exc:  # 回调里绝不能让异常冒到 C 层
                owner.error = "回调异常: %s" % exc

        return on_packet

    def _loop(self):
        dll = _load()
        try:
            dll.pcap_loop(ctypes.c_void_p(self.handle), -1, self._cb, None)
        except Exception as exc:
            self.error = str(exc)

    # ------------------------------------------------------------------
    def drain(self, max_items: int = 2000) -> list:
        with self.lock:
            out = self.queue[:max_items]
            del self.queue[:len(out)]
        self.kept += len(out)
        return out

    def close(self):
        self.stop_flag = True
        try:
            if self.handle:
                _load().pcap_breakloop(ctypes.c_void_p(self.handle))
        except Exception:
            pass
        time.sleep(0.05)
        try:
            if self.handle:
                _load().pcap_close(ctypes.c_void_p(self.handle))
        except Exception:
            pass
        self.handle = None

    def stats(self) -> dict:
        return {"device": self.device, "iface": self.adapter.get("name", ""),
                "error": self.error, "since": self.since, "raw": self.raw,
                "kept": self.kept, "bytes": self.bytes, "bpf": self.bpf,
                "linktype": self.linktype}


_sniffer = None


def start(adapter: dict, bpf: str = "") -> tuple:
    global _sniffer
    with _lock:
        if _sniffer is not None:
            stop()
        cli = Sniffer(adapter, bpf)
        ok, msg = cli.open()
        if ok:
            _sniffer = cli
            return True, msg
        return False, msg


def stop():
    global _sniffer
    with _lock:
        if _sniffer is not None:
            try:
                _sniffer.close()
            finally:
                _sniffer = None


def get_sniffer():
    return _sniffer


def status() -> dict:
    ok, why = is_available()
    return {"available": ok, "error": why, "devices": list_devices() if ok else []}
