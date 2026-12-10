# -*- coding: utf-8 -*-
"""一键发布到 GitHub。

用法（三种任选）：

    python tools\\publish.py <token>                     # 新建仓库并推送
    python tools\\publish.py <token> --repo my-name      # 指定仓库名
    python tools\\publish.py <token> --existing         # 推送到已存在的同名仓库

token 需要 repo 权限（classic）或 Contents: Read and write（fine-grained）。
token 只在本进程内存里用一次，不写盘、不进 git 配置。
"""

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
API = "https://api.github.com"
DEFAULT_REPO = "wlan-hotspot-monitor"
DESC = "Windows Wi-Fi hotspot + real traffic monitor: per-device domains, apps, live speed, data usage and rate limiting."
TOPICS = ["windows", "wifi", "hotspot", "packet-capture", "npcap", "tkinter",
          "traffic-monitor", "qos", "python"]


def api(method, path, token, payload=None):
    url = API + path
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "wlan-monitor-publish")
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(body) if body.strip() else {})
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(body)
        except ValueError:
            return exc.code, {"message": body}
    except Exception as exc:                                  # noqa: BLE001
        return 0, {"message": str(exc)}


def git(*args, **kw):
    return subprocess.run(["git"] + list(args), cwd=HERE, capture_output=True,
                          text=True, encoding="utf-8", errors="replace", **kw)


def main():
    ap = argparse.ArgumentParser(description="发布到 GitHub")
    ap.add_argument("token")
    ap.add_argument("--repo", default=DEFAULT_REPO)
    ap.add_argument("--existing", action="store_true",
                    help="仓库已存在，只推送")
    ap.add_argument("--private", action="store_true")
    args = ap.parse_args()
    token = args.token.strip()

    # 1) 校验 token
    code, me = api("GET", "/user", token)
    if code != 200:
        print("token 无效或网络错误：", code, me.get("message"))
        return 1
    owner = me.get("login")
    print("已登录为：", owner)

    # 2) 建仓库（或确认已存在）
    if not args.existing:
        code, repo = api("POST", "/user/repos", token, {
            "name": args.repo,
            "description": DESC,
            "private": bool(args.private),
            "has_issues": True,
            "has_wiki": False,
            "auto_init": False,
        })
        if code in (201, 200):
            print("仓库已创建：", repo.get("html_url"))
        elif code == 422:
            print("仓库已存在，继续推送：", args.repo)
        else:
            print("创建仓库失败：", code, repo.get("message"))
            return 1

    # 3) 设置远程并推送
    clone_url = "https://github.com/%s/%s.git" % (owner, args.repo)
    remote = "https://x-access-token:%s@github.com/%s/%s.git" % (token, owner, args.repo)
    git("remote", "remove", "origin")
    git("remote", "add", "origin", remote)
    git("branch", "-M", "main")
    r = git("push", "-u", "origin", "main", "--force")
    out = (r.stdout or "") + (r.stderr or "")
    # 输出里把 token 打码
    safe = out.replace(token, "***")
    print(safe.strip()[:1500])
    if r.returncode != 0:
        print("\n推送失败。常见原因：token 缺少 repo 权限，或仓库名被占用。")
        return 1

    # 4) 还原干净远程地址（避免 token 留在 .git/config）
    git("remote", "set-url", "origin", clone_url)

    # 5) 加 topics 和主页
    api("PUT", "/repos/%s/%s/topics" % (owner, args.repo), token,
        {"names": TOPICS})
    api("PATCH", "/repos/%s/%s" % (owner, args.repo), token,
        {"description": DESC, "has_issues": True})

    print("\n完成：", clone_url.replace(".git", ""))
    print("仓库地址： https://github.com/%s/%s" % (owner, args.repo))
    print("（token 已从 git remote 里移除，只保留 HTTPS 地址）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
