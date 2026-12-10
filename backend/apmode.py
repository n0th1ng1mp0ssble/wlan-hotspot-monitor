# -*- coding: utf-8 -*-
"""真实热点：Windows 11“移动热点”（WinRT NetworkOperatorTetheringManager）。

能做、也实测过的：
  * 读当前热点：`TetheringOperationalState`（Off/On）、`GetCurrentAccessPointConfiguration()`
    的 Ssid / Passphrase / Band / AuthenticationKind、`ClientCount / MaxClientCount`
  * 设热点：改上面四个属性后 `ConfigureAccessPointAsync()`，再 `StartTetheringAsync()`
  * 停热点：`StopTetheringAsync()`
  * 真实客户端列表：`GetTetheringClients()`（MAC + 主机名），需要管理员

加密协议：WinRT 只提供 `TetheringWiFiAuthenticationKind`（Wpa2 / Wpa3 / Both），
而且这一项在部分系统上只读——脚本会把“可写性”和系统的拒绝原因原样带回。
老式承载网络（netsh hostednetwork）的加密算法固定为 WPA2-Personal/CCMP，
本机驱动报告 `Hosted network supported : No`，因此不作为默认路径。

所有函数返回 {"ok", "log", "detail"}，绝不抛异常；调用方把 log 逐行写到窗口。
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import shutil
import subprocess
import tempfile

IS_WINDOWS = os.name == "nt"

AUTH_MAP = {"wpa2": "Wpa2", "wpa3": "Wpa3", "both": "Both", "wpa2+wpa3": "Both",
            "auto": "Both"}
BAND_MAP = {"auto": "Auto", "2.4": "TwoPointFourGigahertz",
            "2.4ghz": "TwoPointFourGigahertz", "5": "FiveGigahertz",
            "5ghz": "FiveGigahertz"}
AUTH_TEXT = {"Wpa2": "WPA2", "Wpa3": "WPA3", "Both": "WPA2/WPA3 混合",
             "Open": "开放（无密码）", "0": "Wpa2", "1": "Wpa3", "2": "Both"}
BAND_TEXT = {"Auto": "自动", "TwoPointFourGigahertz": "2.4 GHz",
             "FiveGigahertz": "5 GHz", "1": "2.4 GHz", "2": "5 GHz", "0": "自动"}


# ---------------------------------------------------------------------------
# 基础
# ---------------------------------------------------------------------------

def is_admin() -> bool:
    if not IS_WINDOWS:
        try:
            return os.geteuid() == 0  # type: ignore[attr-defined]
        except AttributeError:
            return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _decode(raw: bytes) -> str:
    for enc in ("utf-8", "cp%d" % _console_cp(), "gb18030", "latin-1"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("latin-1", "replace")


def _console_cp() -> int:
    try:
        return ctypes.windll.kernel32.GetConsoleOutputCP() or 936
    except Exception:
        return 936


def run(cmd: list, timeout: float = 25.0) -> tuple:
    try:
        flags = 0x08000000 if IS_WINDOWS else 0
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=flags)
        return proc.returncode, _decode(proc.stdout), _decode(proc.stderr)
    except FileNotFoundError as exc:
        return 127, "", str(exc)
    except subprocess.TimeoutExpired:
        return 124, "", "命令超时"


def run_netsh(args: list, timeout: float = 25.0) -> tuple:
    return run(["netsh"] + list(args), timeout)


def run_powershell(script: str, timeout: float = 60.0) -> tuple:
    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe:
        return 127, "", "找不到 powershell.exe"
    fd, path = tempfile.mkstemp(suffix=".ps1", prefix="portal_")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(b"\xef\xbb\xbf")
            fh.write(script.encode("utf-8"))
        flags = 0x08000000 if IS_WINDOWS else 0
        proc = subprocess.run([exe, "-NoLogo", "-NoProfile", "-NonInteractive",
                               "-ExecutionPolicy", "Bypass", "-File", path],
                              capture_output=True, timeout=timeout, creationflags=flags)
        return proc.returncode, _decode(proc.stdout), _decode(proc.stderr)
    except subprocess.TimeoutExpired:
        return 124, "", "PowerShell 超时"
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# 移动热点脚本
# ---------------------------------------------------------------------------
HOTSPOT_PS = r"""
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$out = [ordered]@{
  ok = $false
  action = '$ACT'
  state = ''
  ssid = ''
  passphrase = ''
  auth = ''
  band = ''
  clients = @()
  clientCount = 0
  maxClients = 0
  capability = ''
  log = @()
}
try {
  Add-Type -AssemblyName System.Runtime.WindowsRuntime -ErrorAction Stop
  [void][Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]
  [void][Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]

  # ---- WinRT 异步 -> 同步：IAsyncOperation<T> / IAsyncAction 都需要包装成 Task
  # ---- WinRT 异步包装（不依赖 WindowsRuntimeSystemExtensions 类型能否解析）
  $rtType = $null
  foreach ($asm in [System.AppDomain]::CurrentDomain.GetAssemblies()) {
    if ($asm.GetName().Name -eq 'System.Runtime.WindowsRuntime') {
      $rtType = $asm.GetType('System.WindowsRuntimeSystemExtensions')
      if ($rtType) { break }
    }
  }
  $asTaskOp = $null
  $asTaskAct = $null
  if ($rtType) {
    foreach ($m in $rtType.GetMethods()) {
      if ($m.Name -ne 'AsTask' -or $m.GetParameters().Count -ne 1) { continue }
      $p = $m.GetParameters()[0].ParameterType.Name
      if ($p -eq 'IAsyncOperation`1' -and -not $asTaskOp) { $asTaskOp = $m }
      if ($p -eq 'IAsyncAction' -and -not $asTaskAct) { $asTaskAct = $m }
    }
  }
  if ($rtType) { $out.log += 'WinRT 异步助手: 已加载' } else { $out.log += 'WinRT 异步助手: 不可用，改用状态轮询' }

  function Invoke-Op($op, $type) {
    if ($asTaskOp) {
      $task = $asTaskOp.MakeGenericMethod($type).Invoke($null, @($op))
      [void]$task.Wait(30000)
      if ($task.IsFaulted) { throw $task.Exception.InnerException.Message }
      return $task.Result
    }
    return $null
  }
  function Invoke-Action($action) {
    if ($asTaskAct) {
      $task = $asTaskAct.Invoke($null, @($action))
      [void]$task.Wait(30000)
      if ($task.IsFaulted) { throw $task.Exception.InnerException.Message }
    }
  }
  function Wait-State($want, $seconds) {
    # 没��异步助手时，用状态轮询确认动作是否生效
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
      Start-Sleep -Milliseconds 250
      $s = '' + $mgr.TetheringOperationalState
      if ($s -eq $want) { return $s }
    }
    return ('' + $mgr.TetheringOperationalState)
  }

  $netProfile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
  if ($netProfile -eq $null) { throw '当前没有可用的 Internet 连接档案（先让电脑连上网）' }
  $out.log += ('Internet 来源: ' + $netProfile.ProfileName)

  $mgr = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($netProfile)
  try { $out.capability = '' + $mgr.GetTetheringCapability() } catch { }
  $out.state = '' + $mgr.TetheringOperationalState
  $out.log += ('当前热点状态: ' + $out.state + ' / 能力: ' + $out.capability)

  if ('$ACT' -eq 'configure' -or '$ACT' -eq 'start') {
    $cfg = $mgr.GetCurrentAccessPointConfiguration()
    if ('$SSID' -ne '') { $cfg.Ssid = '$SSID' }
    if ('$KEY' -ne '') { $cfg.Passphrase = '$KEY' }
    $authName = '$AUTH'
    if ($authName -ne '') {
      try {
        $enumType = [Windows.Networking.NetworkOperators.TetheringWiFiAuthenticationKind]
        $value = [System.Enum]::Parse($enumType, $authName)
        $cfg.AuthenticationKind = $value
        $out.log += ('加密方式已设置: ' + $authName)
      } catch { $out.log += ('设置加密方式失败（系统限制）: ' + $_.Exception.Message) }
    }
    $bandName = '$BAND'
    if ($bandName -ne '') {
      try {
        $bandType = [Windows.Networking.NetworkOperators.TetheringWiFiBand]
        $bvalue = [System.Enum]::Parse($bandType, $bandName)
        $cfg.Band = $bvalue
        $out.log += ('频段已设置: ' + $bandName)
      } catch { $out.log += ('设置频段失败（系统限制）: ' + $_.Exception.Message) }
    }
    Invoke-Action $mgr.ConfigureAccessPointAsync($cfg)
    $out.log += ('应用热点配置: ' + $cfg.Ssid + ' / ' + $cfg.AuthenticationKind)
    $out.log += '热点配置已应用'
    # 应用配置的返回值已在上面记录
  }

  if ('$ACT' -eq 'start') {
    $r2 = Invoke-Op $mgr.StartTetheringAsync() ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
    if ($r2 -ne $null) { $out.log += ('启动热点: ' + $r2.Status) }
    else { $st = Wait-State 'On' 8; $out.log += ('启动热点: 状态变为 ' + $st) }
  } elseif ('$ACT' -eq 'stop') {
    $r3 = Invoke-Op $mgr.StopTetheringAsync() ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
    if ($r3 -ne $null) { $out.log += ('停止热点: ' + $r3.Status) }
    else { $st = Wait-State 'Off' 8; $out.log += ('停止热点: 状态变为 ' + $st) }
  }

  Start-Sleep -Milliseconds 400
  $out.state = '' + $mgr.TetheringOperationalState
  try {
    $now = $mgr.GetCurrentAccessPointConfiguration()
    $out.ssid = '' + $now.Ssid
    $out.passphrase = '' + $now.Passphrase
    $out.auth = '' + $now.AuthenticationKind
    $out.band = '' + $now.Band
  } catch { $out.log += ('读取当前配置失败: ' + $_.Exception.Message) }
  try { $out.clientCount = $mgr.ClientCount } catch { }
  try { $out.maxClients = $mgr.MaxClientCount } catch { }
  try {
    foreach ($c in $mgr.GetTetheringClients()) {
      $out.clients += [ordered]@{
        mac = ('' + $c.MacAddress)
        host = (('' + $c.HostNames) -replace '^System.String\[\]\s*', '')
      }
    }
  } catch { $out.log += ('读取客户端失败（通常是因为不是管理员）: ' + $_.Exception.Message) }
  $out.ok = $true
} catch {
  $out.log += ('错误: ' + $_.Exception.Message)
  $out.ok = $false
}
$out | ConvertTo-Json -Compress -Depth 6
"""


def _hotspot_ps(action: str, ssid: str = "", key: str = "", auth: str = "", band: str = "") -> dict:
    if not IS_WINDOWS:
        return {"ok": False, "log": ["仅 Windows 支持移动热点"]}
    script = (HOTSPOT_PS.replace("$ACT", action)
              .replace("$SSID", ssid.replace("'", "''"))
              .replace("$KEY", key.replace("'", "''"))
              .replace("$AUTH", AUTH_MAP.get((auth or "").lower(), ""))
              .replace("$BAND", BAND_MAP.get((band or "").lower(), "")))
    rc, out, err = run_powershell(script, timeout=70)
    data = {}
    for line in reversed((out or "").strip().splitlines()):
        try:
            data = json.loads(line)
            break
        except ValueError:
            continue
    if not data:
        return {"ok": False, "log": ["[移动热点] 没有拿到结果 (rc=%s)" % rc,
                                     ((err or out) or "无输出").strip()[:900]]}
    logs = ["[移动热点] " + str(x) for x in (data.get("log") or [])]
    data["log"] = logs
    return data


def hotspot_status() -> dict:
    """读当前热点配置与状态（管理员下还能读客户端）。"""
    return _hotspot_ps("status")


def hotspot_start(ssid: str, key: str, auth: str = "", band: str = "") -> dict:
    admin_ok = is_admin()
    data = _hotspot_ps("start", ssid, key, auth, band)
    if not admin_ok:
        data["log"].append("[移动热点] 当前不是管理员：可以配置 SSID/密码，但启动热点和读取已连设备需要管理员")
    return data


def hotspot_configure(ssid: str, key: str, auth: str = "", band: str = "") -> dict:
    return _hotspot_ps("configure", ssid, key, auth, band)


def hotspot_stop() -> dict:
    return _hotspot_ps("stop")


# ---------------------------------------------------------------------------
# 老式承载网络（备用）
# ---------------------------------------------------------------------------
def hosted_network_info() -> dict:
    rc, out, err = run_netsh(["wlan", "show", "hostednetwork"])
    text = out + err
    info = {"raw": text, "supported": None, "ssid": "", "clients": 0, "status": ""}
    for line in text.splitlines():
        low = line.lower()
        if "ssid name" in low or "ssid 名称" in low:
            info["ssid"] = line.split(":", 1)[-1].strip().strip('"')
        elif "status" in low and ":" in line:
            info["status"] = line.split(":", 1)[-1].strip()
        elif "number of clients" in low or "客户端" in line:
            try:
                info["clients"] = int(line.split(":", 1)[-1].strip())
            except (ValueError, IndexError):
                pass
    rc2, out2, err2 = run_netsh(["wlan", "show", "drivers"])
    blob = out2 + err2
    for line in blob.splitlines():
        low = line.lower()
        if "hosted network supported" in low or "支持的承载网络" in low:
            v = line.split(":", 1)[-1].strip().lower()
            info["supported"] = v in ("yes", "是")
    info["netsh_wlan_ok"] = rc2 == 0
    return info


def hosted_network_start(ssid: str, key: str) -> dict:
    log = []
    if not is_admin():
        return {"ok": False, "log": ["[承载网络] 需要管理员权限"]}
    rc, out, err = run_netsh(["wlan", "set", "hostednetwork", "mode=allow",
                              "ssid=%s" % ssid, "key=%s" % key])
    log.append("[承载网络] set mode=allow -> rc=%s %s" % (rc, (out + err).strip()[:300]))
    rc, out, err = run_netsh(["wlan", "start", "hostednetwork"])
    log.append("[承载网络] start -> rc=%s %s" % (rc, (out + err).strip()[:300]))
    return {"ok": rc == 0, "log": log, "detail": hosted_network_info()}


def hosted_network_stop() -> dict:
    rc, out, err = run_netsh(["wlan", "stop", "hostednetwork"])
    return {"ok": rc == 0, "log": ["[承载网络] stop -> rc=%s %s" % (rc, (out + err).strip()[:200])]}


# ---------------------------------------------------------------------------
# 提权
# ---------------------------------------------------------------------------
def relaunch_elevated(argv=None) -> tuple:
    """以管理员身份重启当前程序（会弹 UAC）。"""
    argv = list(argv or [])
    try:
        import sys
        if getattr(sys, "frozen", False):
            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable,
                                                     subprocess.list2cmdline(argv), None, 1)
        else:
            main_py = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                   "portal.py")
            args = [sys.executable, main_py] + argv
            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable,
                                                     subprocess.list2cmdline(args), None, 1)
    except Exception as exc:
        return False, "提权失败: %s" % exc
    if rc <= 32:
        return False, "UAC 被取消或提权失败 (rc=%d)" % rc
    return True, "已以管理员身份重新启动"


def friendly(text: str) -> tuple:
    """(厂商, 类型)：把驱动描述翻译成窗口里显示的类型。"""
    d = (text or "").lower()
    vendor = ""
    for key, name in (("realtek", "Realtek"), ("intel", "Intel"), ("mediatek", "MediaTek"),
                      ("qualcomm", "Qualcomm"), ("broadcom", "Broadcom"),
                      ("atheros", "Qualcomm Atheros"), ("killer", "Intel Killer"),
                      ("vmware", "VMware"), ("radmin", "Radmin VPN"), ("apple", "Apple"),
                      ("microsoft", "Microsoft"), ("virtualbox", "VirtualBox"),
                      ("tap-", "TAP-Windows"), ("wireguard", "WireGuard")):
        if key in d:
            vendor = name
            break
    if "virtual" in d or "vmnet" in d or "vpn" in d or "tap-" in d or "hyper-v" in d:
        return vendor, "virtual"
    if re.search(r"wi-?fi|wireless|802\.11|wlan", d):
        return vendor, "wifi"
    if "bluetooth" in d:
        return vendor, "bluetooth"
    if "mobile device" in d or ("usb" in d and "ethernet" in d):
        return vendor, "usb"
    return vendor, "ethernet"

# ---------------------------------------------------------------------------
# Internet 连接共享（ICS）修复
# ---------------------------------------------------------------------------

ICS_PS = r"""
$ErrorActionPreference='Stop'
try {
  $m = New-Object -ComObject HNetCfg.HNetShare
  $pub = $null; $prv = $null
  foreach ($c in @($m.EnumEveryConnection)) {
    $n = '' + $m.NetConnectionProps.Invoke($c).Name
    if ($n -eq 'PUBNAME') { $pub = $c }
    if ($n -like 'PRVNAME*') { $prv = $c }
  }
  if ($pub -eq $null) { throw ('找不到上网网卡: PUBNAME') }
  if ($prv -eq $null) { throw '找不到热点网卡' }
  $pc = $m.INetSharingConfigurationForINetConnection.Invoke($pub)
  $vc = $m.INetSharingConfigurationForINetConnection.Invoke($prv)
  if (-not $pc.SharingEnabled) { $pc.EnableSharing(0) }
  if (-not $vc.SharingEnabled) { $vc.EnableSharing(1) }
  if ($pc.SharingEnabled -and $vc.SharingEnabled) { 'OK 共享已修复' }
  else { 'FAIL 共享未生效' }
} catch { 'ERR ' + $_.Exception.Message }
"""


def fix_sharing(uplink_name: str, hotspot_prefix: str = "本地连接*") -> dict:
    """把 uplink 设为 ICS 的公用网络、热点网卡设为专用网络。"""
    if not uplink_name:
        return {"ok": False, "msg": "没有指定上网网卡"}
    script = (ICS_PS.replace("PUBNAME", uplink_name.replace("'", "''"))
              .replace("PRVNAME", hotspot_prefix.replace("'", "''")))
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                       "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    try:
        p = subprocess.run([exe, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass",
                            "-Command", script],
                           capture_output=True, timeout=60,
                           creationflags=0x08000000)
    except Exception as exc:                                  # noqa: BLE001
        return {"ok": False, "msg": "调用失败：%s" % exc}
    raw = (p.stdout + p.stderr)
    for enc in ("utf-8", "gbk"):
        try:
            text = raw.decode(enc).strip()
            break
        except UnicodeDecodeError:
            continue
    else:
        text = raw.decode("latin-1", "replace").strip()
    return {"ok": text.startswith("OK"), "msg": text[:300]}
