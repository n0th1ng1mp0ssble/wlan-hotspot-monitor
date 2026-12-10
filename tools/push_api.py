# -*- coding: utf-8 -*-
"""git 网络不稳时的备用推送：用 GitHub API 逐文件提交。

做法：
  1. 取远程 main 的当前 commit 与其 tree
  2. 对比本地 HEAD 的文件，只提交有变化的
  3. 创建 blob -> 新 tree -> commit -> 更新 ref
"""

import base64
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OWNER = "n0th1ng1mp0ssble"
REPO = "wlan-hotspot-monitor"
API = "https://api.github.com"


def api(method, path, token, payload=None, timeout=60):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(API + path, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "wlan-push")
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
            return r.status, (json.loads(body) if body.strip() else {})
    except urllib.error.HTTPError as e:
        return e.code, {"message": e.read().decode("utf-8", "replace")}
    except Exception as e:                                    # noqa: BLE001
        return 0, {"message": str(e)}


def git(*args):
    r = subprocess.run(["git"] + list(args), cwd=HERE, capture_output=True,
                       text=True, encoding="utf-8", errors="replace")
    return r.stdout.strip()


def main():
    token = sys.argv[1].strip()
    message = sys.argv[2] if len(sys.argv) > 2 else "update"

    files = git("ls-tree", "-r", "--name-only", "HEAD").splitlines()
    files = [f for f in files if f.strip()]
    print("本地文件数:", len(files))

    # 远程当前状态
    code, ref = api("GET", "/repos/%s/%s/git/ref/heads/main" % (OWNER, REPO), token)
    if code != 200:
        print("取远程 ref 失败:", code, ref.get("message"))
        return 1
    parent = ref["object"]["sha"]
    print("远程 main =", parent)

    code, pcommit = api("GET", "/repos/%s/%s/git/commits/%s" % (OWNER, REPO, parent), token)
    base_tree = pcommit["tree"]["sha"]

    # 远程已有文件列表
    code, rtree = api("GET", "/repos/%s/%s/git/trees/%s?recursive=1" %
                      (OWNER, REPO, base_tree), token)
    remote = {}
    if code == 200:
        for e in rtree.get("tree", []):
            if e["type"] == "blob":
                remote[e["path"]] = e["sha"]
    print("远程文件数:", len(remote))

    changed = []
    for rel in files:
        full = os.path.join(HERE, rel.replace("/", os.sep))
        with open(full, "rb") as fh:
            content = fh.read()
        blob_sha = git("hash-object", full)
        if remote.get(rel) == blob_sha:
            continue
        code, blob = api("POST", "/repos/%s/%s/git/blobs" % (OWNER, REPO), token, {
            "content": base64.b64encode(content).decode(),
            "encoding": "base64",
        })
        if code not in (200, 201):
            print("  上传 blob 失败:", rel, code, blob.get("message")[:120])
            return 1
        changed.append({"path": rel, "mode": "100644", "type": "blob",
                        "sha": blob["sha"]})
        print("  已上传:", rel)

    if not changed:
        print("没有变化，无需提交")
        return 0

    code, tree = api("POST", "/repos/%s/%s/git/trees" % (OWNER, REPO), token, {
        "base_tree": base_tree, "tree": changed})
    if code not in (200, 201):
        print("建 tree 失败:", code, tree.get("message"))
        return 1

    code, commit = api("POST", "/repos/%s/%s/git/commits" % (OWNER, REPO), token, {
        "message": message, "tree": tree["sha"], "parents": [parent]})
    if code not in (200, 201):
        print("建 commit 失败:", code, commit.get("message"))
        return 1
    print("新 commit:", commit["sha"][:10])

    code, upd = api("PATCH", "/repos/%s/%s/git/refs/heads/main" % (OWNER, REPO), token,
                    {"sha": commit["sha"], "force": False})
    if code not in (200, 201):
        print("更新 ref 失败:", code, upd.get("message"))
        return 1
    print("已更新 main ->", upd["object"]["sha"][:10])

    # 本地也同步：把本地 main 指向同一个树（内容一致，只是 commit 不同）
    print("\n完成。远程 main 已更新。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
