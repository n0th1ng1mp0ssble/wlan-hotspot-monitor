# -*- coding: utf-8 -*-
"""把 platform_stats 接进 realgw.snapshot，并给 apmode 增加 fix_sharing。"""

import ast
import os

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def patch_realgw():
    path = os.path.join(BASE, "backend", "realgw.py")
    src = open(path, encoding="utf-8").read()
    if "platform_stats" in src:
        print("realgw 已有 platform_stats")
        return
    anchor = '        self._calc_speeds(snap["devices"])'
    assert anchor in src, "找不到 _calc_speeds 调用"
    block = ('        try:\n'
             '            snap["platform_stats"] = (self.analyzer.platform_stats()\n'
             '                                      if self.analyzer else [])\n'
             '        except Exception:\n'
             '            snap["platform_stats"] = []\n')
    src = src.replace(anchor, block + anchor, 1)
    ast.parse(src)
    open(path, "w", encoding="utf-8", newline="\n").write(src)
    print("realgw 已接入 platform_stats")


FIX_SHARING = r'''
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
'''


def patch_apmode():
    path = os.path.join(BASE, "backend", "apmode.py")
    src = open(path, encoding="utf-8").read()
    if "def fix_sharing" in src:
        print("apmode 已有 fix_sharing")
        return
    src = src.rstrip() + "\n\n" + FIX_SHARING.strip() + "\n"
    ast.parse(src)
    open(path, "w", encoding="utf-8", newline="\n").write(src)
    print("apmode 已加 fix_sharing")


def main():
    patch_realgw()
    patch_apmode()
    # 检查 import
    for path in (os.path.join(BASE, "backend", "realgw.py"),
                 os.path.join(BASE, "backend", "apmode.py"),
                 os.path.join(BASE, "backend", "traffic.py"),
                 os.path.join(BASE, "backend", "appwin.py")):
        ast.parse(open(path, encoding="utf-8").read())
        print("OK", os.path.basename(path))


if __name__ == "__main__":
    main()
