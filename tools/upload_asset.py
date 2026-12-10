# -*- coding: utf-8 -*-
"""上传 Release 附件（带重试，避免大文件 SSL 中断）。"""

import json
import os
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OWNER = "n0th1ng1mp0ssble"
REPO = "wlan-hotspot-monitor"
API = "https://api.github.com"


def api(method, path, token, payload=None, raw=None, ctype=None, timeout=600):
    data = raw if raw is not None else (json.dumps(payload).encode() if payload else None)
    req = urllib.request.Request(API + path, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "wlan-monitor-release")
    if data is not None:
        req.add_header("Content-Type", ctype or "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
            return r.status, (json.loads(body) if body.strip().startswith(("{", "[")) else {})
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(body)
        except ValueError:
            return e.code, {"message": body}
    except Exception as e:                                    # noqa: BLE001
        return 0, {"message": str(e)}


def main():
    token = sys.argv[1].strip()
    tag = sys.argv[2] if len(sys.argv) > 2 else "v2.0.0"
    zip_path = os.path.join(HERE, "release", "WLAN-Monitor-%s.zip" % tag)
    size = os.path.getsize(zip_path)
    print("文件：%s（%.1f MB）" % (zip_path, size / 1024 / 1024))

    code, rel = api("GET", "/repos/%s/%s/releases/tags/%s" % (OWNER, REPO, tag), token)
    if code != 200:
        print("找不到 Release：", code, rel.get("message"))
        return 1
    rid = rel["id"]
    print("Release id =", rid)

    # 已有同名附件先删
    code, assets = api("GET", "/repos/%s/%s/releases/%d/assets" % (OWNER, REPO, rid), token)
    name = os.path.basename(zip_path)
    if isinstance(assets, list):
        for a in assets:
            if a.get("name") == name:
                api("DELETE", "/repos/%s/%s/releases/assets/%d" % (OWNER, REPO, a["id"]), token)
                print("删除旧附件：", name)

    upload_base = "https://uploads.github.com/repos/%s/%s/releases/%d/assets" % (
        OWNER, REPO, rid)
    for attempt in range(1, 5):
        print("第 %d 次上传…" % attempt)
        with open(zip_path, "rb") as fh:
            raw = fh.read()
        req = urllib.request.Request(upload_base + "?name=" + name, data=raw, method="POST")
        req.add_header("Authorization", "Bearer " + token)
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("User-Agent", "wlan-monitor-release")
        req.add_header("Content-Type", "application/zip")
        req.add_header("Content-Length", str(len(raw)))
        try:
            with urllib.request.urlopen(req, timeout=900) as r:
                body = json.loads(r.read().decode())
            print("上传成功：", body.get("name"),
                  "%.1f MB" % (body.get("size", 0) / 1024 / 1024))
            print("下载地址：", body.get("browser_download_url"))
            return 0
        except urllib.error.HTTPError as e:
            print("  HTTP %s：%s" % (e.code, e.read().decode("utf-8", "replace")[:300]))
        except Exception as e:                                # noqa: BLE001
            print("  失败：%s" % e)
        time.sleep(3 * attempt)
    print("附件上传多次失败")
    return 1


if __name__ == "__main__":
    sys.exit(main())
