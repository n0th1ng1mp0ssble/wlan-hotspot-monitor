# -*- coding: utf-8 -*-
"""按设备限速：Windows 自带 QoS（New-NetQosPolicy），真实生效。

设计要点（来自实测）：
  * Windows 的 Get-NetQosPolicy 在跨进程/非管理员调起时常常返回空，
    所以「查」也要用管理员身份的那次调用完成；本模块所有查询都走 _ps，
    而 _ps 只在管理员进程里可用（程序本身以管理员运行）。
  * ThrottleRateActionBitsPerSecond 读回来是空，限速值记在本地缓存。
  * 策略名统一 WLANLimiter-<IP>，便于枚举与删除。

限制：Windows QoS 只整形**出站/上行**流量；下行（外网->设备）没有等价机制。
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import time

PREFIX = "WLANLimiter-"
CACHE = os.path.join(tempfile.gettempdir(), "wlan_limits.json")
WINPS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


# ---------------------------------------------------------------------------
# 基础
# ---------------------------------------------------------------------------

def _ps(script: str, timeout: float = 60) -> str:
    try:
        p = subprocess.run(
            [WINPS, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-Command", script],
            capture_output=True, timeout=timeout, creationflags=0x08000000)
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    except Exception as exc:
        return "ERR " + str(exc)
    raw = p.stdout + p.stderr
    for enc in ("utf-8", "gbk"):
        try:
            return raw.decode(enc).strip()
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", "replace").strip()


def _name(ip: str) -> str:
    return PREFIX + re.sub(r"[^0-9.]", "", ip)


def is_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def available() -> bool:
    return "True" in _ps("(Get-Command New-NetQosPolicy -ErrorAction SilentlyContinue) -ne $null")


# ---------------------------------------------------------------------------
# 本地缓存：IP -> kbps
# ---------------------------------------------------------------------------

def _load_cache() -> dict:
    try:
        with open(CACHE, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_cache(d: dict) -> None:
    try:
        with open(CACHE, "w", encoding="utf-8") as fh:
            json.dump(d, fh, ensure_ascii=False, indent=2)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# 核心操作：一次调用完成
# ---------------------------------------------------------------------------

CREATE_TPL = """
$ErrorActionPreference = 'Continue'
$name = '{name}'
foreach ($st in @('ActiveStore','PersistentStore')) {{
  Get-NetQosPolicy -PolicyStore $st -ErrorAction SilentlyContinue |
    Where-Object {{ $_.Name -eq $name }} |
    Remove-NetQosPolicy -PolicyStore $st -Confirm:$false -ErrorAction SilentlyContinue
}}
Start-Sleep -Milliseconds 300
try {{
  New-NetQosPolicy -Name $name -IPSrcPrefixMatchCondition '{ip}/32' `
    -ThrottleRateActionBitsPerSecond {bits} -PolicyStore ActiveStore `
    -ErrorAction Stop | Out-Null
  'RESULT=CREATED'
}} catch {{
  'RESULT=FAIL ' + $_.Exception.Message
}}
$found = $false
foreach ($st in @('ActiveStore','PersistentStore')) {{
  $p = Get-NetQosPolicy -PolicyStore $st -ErrorAction SilentlyContinue |
       Where-Object {{ $_.Name -eq $name }}
  if ($p) {{ $found = $true }}
}}
'EXISTS=' + $found
"""

REMOVE_TPL = """
$ErrorActionPreference = 'Continue'
$name = '{name}'
foreach ($st in @('ActiveStore','PersistentStore')) {{
  Get-NetQosPolicy -PolicyStore $st -ErrorAction SilentlyContinue |
    Where-Object {{ $_.Name -eq $name }} |
    Remove-NetQosPolicy -PolicyStore $st -Confirm:$false -ErrorAction SilentlyContinue
}}
Start-Sleep -Milliseconds 300
$found = $false
foreach ($st in @('ActiveStore','PersistentStore')) {{
  $p = Get-NetQosPolicy -PolicyStore $st -ErrorAction SilentlyContinue |
       Where-Object {{ $_.Name -eq $name }}
  if ($p) {{ $found = $true }}
}}
'EXISTS=' + $found
"""

LIST_TPL = """
$ErrorActionPreference = 'Continue'
foreach ($st in @('ActiveStore','PersistentStore')) {{
  Get-NetQosPolicy -PolicyStore $st -ErrorAction SilentlyContinue |
    Where-Object {{ $_.Name -like '{prefix}*' }} |
    ForEach-Object {{ 'NAME=' + $_.Name }}
}}
'END'
"""

CLEAR_TPL = """
$ErrorActionPreference = 'Continue'
foreach ($st in @('ActiveStore','PersistentStore')) {{
  Get-NetQosPolicy -PolicyStore $st -ErrorAction SilentlyContinue |
    Where-Object {{ $_.Name -like '{prefix}*' }} |
    Remove-NetQosPolicy -PolicyStore $st -Confirm:$false -ErrorAction SilentlyContinue
}}
'OK'
"""


def limit(ip: str, kbps: float) -> dict:
    """把来自 ip 的流量限速到 kbps 千比特/秒；kbps<=0 取消限速。"""
    if not ip:
        return {"ok": False, "raw": "缺少 IP", "ip": ip, "kbps": 0}
    name = _name(ip)
    cache = _load_cache()

    if not kbps or float(kbps) <= 0:
        out = _ps(REMOVE_TPL.format(name=name))
        cache.pop(ip, None)
        _save_cache(cache)
        _LIST_CACHE["ts"] = 0.0
        return {"ok": "EXISTS=False" in out, "raw": out, "ip": ip, "kbps": 0}

    if not is_admin():
        return {"ok": False, "raw": "需要管理员权限", "ip": ip, "kbps": kbps}

    bits = int(float(kbps) * 1000)
    out = _ps(CREATE_TPL.format(name=name, ip=ip, bits=bits))
    _LIST_CACHE["ts"] = 0.0
    ok = "RESULT=CREATED" in out and "EXISTS=True" in out
    if ok:
        cache[ip] = float(kbps)
        _save_cache(cache)
    return {"ok": ok, "raw": out, "ip": ip, "kbps": kbps}


def clear_all() -> dict:
    _ps(CLEAR_TPL.format(prefix=PREFIX))
    _save_cache({})
    _LIST_CACHE["ts"] = 0.0
    _LIST_CACHE["data"] = {}
    return {"ok": True, "raw": "cleared"}


_LIST_CACHE = {"ts": 0.0, "data": {}}
_LIST_TTL = 30.0


def list_limits(force: bool = False) -> dict:
    """返回 {IP: kbps}。策略是否存在由系统决定，限速值取自缓存。"""
    now = time.time()
    if not force and now - _LIST_CACHE["ts"] < _LIST_TTL:
        return dict(_LIST_CACHE["data"])
    out = _ps(LIST_TPL.format(prefix=PREFIX))
    names = [l[len("NAME="):].strip() for l in out.splitlines()
             if l.startswith("NAME=")]
    cache = _load_cache()
    result = {}
    for n in names:
        ip = n[len(PREFIX):]
        if ip.count(".") == 3:
            result[ip] = float(cache.get(ip, 0) or 0)
    for ip in list(cache):
        if ip not in result:
            cache.pop(ip, None)
    _save_cache(cache)
    _LIST_CACHE["ts"] = time.time()
    _LIST_CACHE["data"] = dict(result)
    return result


def purge_stale() -> dict:
    """清掉所有前缀策略（含早期测试残留）。"""
    return clear_all()

# ---------------------------------------------------------------------------
# 后台刷新（界面绝不能等 PowerShell）
# ---------------------------------------------------------------------------
_bg_thread = None
_bg_lock = __import__("threading").Lock()


def list_limits_bg() -> dict:
    """立即返回缓存；同时后台刷新，绝不阻塞界面。"""
    global _bg_thread
    now = time.time()
    if now - _LIST_CACHE["ts"] < _LIST_TTL:
        return dict(_LIST_CACHE["data"])
    with _bg_lock:
        if _bg_thread is None or not _bg_thread.is_alive():
            _bg_thread = __import__("threading").Thread(
                target=lambda: list_limits(force=True), daemon=True)
            _bg_thread.start()
    return dict(_LIST_CACHE["data"])
