# -*- coding: utf-8 -*-
"""把打包好的 release 目录打成 zip 并发布到 GitHub Releases。

用法：
    python tools\\release.py <token> [--tag v2.0.0] [--draft]

做的事：
  1. 把 release\\WLAN-Monitor 打成 zip
  2. 创建（或复用）git tag 并推送
  3. 创建 GitHub Release，上传 zip
"""

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OWNER = "n0th1ng1mp0ssble"
REPO = "wlan-hotspot-monitor"
API = "https://api.github.com"
RELEASE_DIR = os.path.join(HERE, "release", "WLAN-Monitor")

NOTES = """## 下载即用

下载 `WLAN-Monitor-{ver}.zip`，解压后双击 `WLAN-Monitor.exe`（会弹 UAC，点“是”）。

**依赖**：[Npcap](https://npcap.com/#download) —— 抓包驱动，安装时勾选
*Install Npcap in WinPcap API-compatible Mode*。

## 功能

- **发 Wi-Fi**：SSID / 密码 / 加密（WPA2 / WPA3 / 混合）/ 频段可改，走 Windows 移动热点
- **共享上网**：任意上行网卡共享给热点，一键「修复共享」
- **看连接者**：真实客户端 MAC、主机名、IP、设备型号
- **看流量去哪**：每台设备访问的域名（TLS SNI / DNS / QUIC）、平台、可能在做的事
- **看明文内容**：只对 HTTP；HTTPS 只看域名，**不解密**
- **实时网速**：每台设备的上传 / 下载速率
- **累计用量**：每台设备的总流量
- **流量卡片**：环形图统计，可弹出为桌面置顶浮窗（可拖动）
- **按设备限速**：Windows QoS 策略，按 IP 限制上行速率

## 说明

- 需要 Windows 10/11 + 管理员权限
- 设备型号靠 UA / 主机名 / 域名指纹推断；iOS/Android 默认随机 MAC，厂商库查不到时如实标注
- 限速只整形上行（Windows QoS 无下行等价机制）
- 请只在自己拥有或已获授权的网络上使用

完整说明见 [README](https://github.com/{owner}/{repo}#readme)。
"""


def api(method, path, token, payload=None, raw=None, content_type=None):
    url = API + path
    data = None
    if raw is not None:
        data = raw
    elif payload is not None:
        data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "wlan-monitor-release")
    if data is not None:
        req.add_header("Content-Type", content_type or "application/json")
    try:
        with urllib.request.urlopen(req, timeout=180) as resp:
            body = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(body) if body.strip().startswith(("{", "[")) else {})
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(body)
        except ValueError:
            return exc.code, {"message": body}
    except Exception as exc:                                  # noqa: BLE001
        return 0, {"message": str(exc)}


def make_zip(tag: str) -> str:
    if not os.path.isdir(RELEASE_DIR):
        raise SystemExit("找不到 release 目录：%s\n先运行 tools\\build_exe.py" % RELEASE_DIR)
    out = os.path.join(HERE, "release", "WLAN-Monitor-%s.zip" % tag)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for root, _dirs, files in os.walk(RELEASE_DIR):
            for f in files:
                full = os.path.join(root, f)
                rel = os.path.relpath(full, os.path.dirname(RELEASE_DIR))
                zf.write(full, rel)
    print("打包：%s（%.1f MB）" % (out, os.path.getsize(out) / 1024 / 1024))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("token")
    ap.add_argument("--tag", default="v2.0.0")
    ap.add_argument("--draft", action="store_true")
    args = ap.parse_args()
    token = args.token.strip()

    code, me = api("GET", "/user", token)
    if code != 200:
        print("token 无效：", code, me.get("message"))
        return 1
    print("已登录：", me.get("login"))

    zip_path = make_zip(args.tag)

    # 打 tag 并推送
    subprocess.run(["git", "tag", "-f", args.tag, "-m", "WLAN Monitor " + args.tag],
                   cwd=HERE, capture_output=True)
    r = subprocess.run(["git", "push", "-f", "origin", args.tag], cwd=HERE,
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    print("推送 tag：", (r.stdout or r.stderr or "").strip()[:200])

    body = NOTES.format(ver=args.tag, owner=OWNER, repo=REPO)
    # 已存在就先删掉重建，避免重复
    code, old = api("GET", "/repos/%s/%s/releases/tags/%s" % (OWNER, REPO, args.tag), token)
    if code == 200 and old.get("id"):
        api("DELETE", "/repos/%s/%s/releases/%d" % (OWNER, REPO, old["id"]), token)
        print("已删除旧的同名 Release")

    code, rel = api("POST", "/repos/%s/%s/releases" % (OWNER, REPO), token, {
        "tag_name": args.tag,
        "name": "WLAN 热点 + 流量监控 " + args.tag,
        "body": body,
        "draft": bool(args.draft),
        "prerelease": False,
    })
    if code not in (200, 201):
        print("创建 Release 失败：", code, rel.get("message"))
        return 1
    print("Release：", rel.get("html_url"))

    upload_url = rel["upload_url"].split("{")[0] + "?name=" + os.path.basename(zip_path)
    with open(zip_path, "rb") as fh:
        raw = fh.read()
    code, asset = api("POST", upload_url.replace(API, ""), token, raw=raw,
                      content_type="application/zip")
    if code in (200, 201):
        print("已上传附件：", asset.get("name"),
              "%.1f MB" % (asset.get("size", 0) / 1024 / 1024))
        print("下载地址：", asset.get("browser_download_url"))
    else:
        print("上传附件失败：", code, asset.get("message"))
        return 1

    print("\n完成：", rel.get("html_url"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
