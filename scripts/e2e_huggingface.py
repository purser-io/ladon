#!/usr/bin/env python3
"""End-to-end check of the server against the real huggingface_hub client.

Usage: HF_ENDPOINT=http://localhost:8080 python3 scripts/e2e_huggingface.py
Logs in as admin (HF_ADMIN_USER/HF_ADMIN_PASSWORD, default admin/admin123),
mints an API token, then exercises create/upload/download/delete.
"""
import os
import sys
import tempfile
import time
import json
import urllib.request

ENDPOINT = os.environ.get("HF_ENDPOINT", "http://localhost:8080").rstrip("/")
USER = os.environ.get("HF_ADMIN_USER", "admin")
PASSWORD = os.environ.get("HF_ADMIN_PASSWORD", "admin123")
os.environ["HF_ENDPOINT"] = ENDPOINT
os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
os.environ["HF_HUB_DISABLE_XET"] = "1"


def post_json(path, body, token=None):
    req = urllib.request.Request(ENDPOINT + path, data=json.dumps(body).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req) as resp:
        return json.load(resp)


def main():
    from huggingface_hub import HfApi, CommitOperationDelete

    session = post_json("/api/login", {"username": USER, "password": PASSWORD})["token"]
    api_token = post_json("/api/token", {"name": "e2e", "scopes": ["read", "write", "delete"]}, session)["token"]
    api = HfApi(endpoint=ENDPOINT, token=api_token)

    me = api.whoami()
    assert me["name"] == USER, me
    print("ok  whoami ->", me["name"])

    repo_id = f"{USER}/e2e-{int(time.time())}"
    url = api.create_repo(repo_id=repo_id, repo_type="model", private=False)
    print("ok  create_repo ->", url)
    api.create_repo(repo_id=repo_id, repo_type="model", exist_ok=True)
    print("ok  create_repo exist_ok")

    with tempfile.TemporaryDirectory() as tmp:
        small = os.path.join(tmp, "config.json")
        with open(small, "w") as f:
            f.write('{"architectures": ["Bert"], "hidden_size": 768}')
        big = os.path.join(tmp, "model.safetensors")
        payload = os.urandom(2 * 1024 * 1024 + 123)
        with open(big, "wb") as f:
            f.write(payload)

        api.upload_file(path_or_fileobj=small, path_in_repo="config.json", repo_id=repo_id, repo_type="model")
        print("ok  upload_file (regular)")
        api.upload_file(path_or_fileobj=big, path_in_repo="weights/model.safetensors", repo_id=repo_id, repo_type="model")
        print("ok  upload_file (lfs, %d bytes)" % len(payload))

        files = sorted(api.list_repo_files(repo_id, repo_type="model"))
        assert files == ["config.json", "weights/model.safetensors"], files
        print("ok  list_repo_files ->", files)

        info = api.repo_info(repo_id, repo_type="model")
        assert len(info.sha) == 40, info.sha
        print("ok  repo_info sha ->", info.sha)

        cache = os.path.join(tmp, "cache")
        p = api.hf_hub_download(repo_id, "config.json", repo_type="model", cache_dir=cache)
        assert open(p).read().startswith('{"architectures"'), open(p).read()
        print("ok  hf_hub_download small")
        p = api.hf_hub_download(repo_id, "weights/model.safetensors", repo_type="model", cache_dir=cache)
        assert open(p, "rb").read() == payload
        print("ok  hf_hub_download lfs content verified")
        p2 = api.hf_hub_download(repo_id, "weights/model.safetensors", repo_type="model", cache_dir=cache)
        assert p == p2
        print("ok  hf_hub_download cache hit")

        snap = api.snapshot_download(repo_id, repo_type="model", cache_dir=os.path.join(tmp, "snap"))
        assert os.path.exists(os.path.join(snap, "config.json")) and os.path.exists(os.path.join(snap, "weights", "model.safetensors"))
        print("ok  snapshot_download ->", snap)

        api.create_commit(repo_id=repo_id, repo_type="model", commit_message="drop config",
                          operations=[CommitOperationDelete(path_in_repo="config.json")])
        files = api.list_repo_files(repo_id, repo_type="model")
        assert files == ["weights/model.safetensors"], files
        print("ok  create_commit delete")

        api.update_repo_settings(repo_id=repo_id, repo_type="model", private=True)
        info = api.repo_info(repo_id, repo_type="model")
        assert info.private is True
        print("ok  update_repo_settings private")

        anon = HfApi(endpoint=ENDPOINT, token=False)
        try:
            anon.repo_info(repo_id, repo_type="model")
            raise SystemExit("private repo readable anonymously")
        except Exception as exc:  # noqa: BLE001
            print("ok  private repo blocked for anonymous (%s)" % type(exc).__name__)

    ds_id = repo_id.replace("e2e-", "ds-")
    api.create_repo(repo_id=ds_id, repo_type="dataset")
    api.upload_file(path_or_fileobj=b"a,b\n1,2\n", path_in_repo="train.csv", repo_id=ds_id, repo_type="dataset")
    with tempfile.TemporaryDirectory() as tmp:
        p = api.hf_hub_download(ds_id, "train.csv", repo_type="dataset", cache_dir=tmp)
        assert open(p).read() == "a,b\n1,2\n"
    print("ok  dataset upload/download")

    # Spaces are plain file repositories here: the SDK argument is accepted and
    # ignored, files round-trip, and the space shows up in the spaces listing.
    space_id = f"{USER}/e2e-space-{int(time.time())}"
    api.create_repo(repo_id=space_id, repo_type="space", space_sdk="gradio")
    api.upload_file(path_or_fileobj=b"import gradio as gr\n", path_in_repo="app.py", repo_id=space_id, repo_type="space")
    api.upload_file(path_or_fileobj=b"gradio\n", path_in_repo="requirements.txt", repo_id=space_id, repo_type="space")
    assert sorted(api.list_repo_files(space_id, repo_type="space")) == ["app.py", "requirements.txt"]
    assert any(s.id == space_id for s in api.list_spaces(author=USER)), "space missing from list_spaces"
    with tempfile.TemporaryDirectory() as tmp:
        p = api.hf_hub_download(space_id, "app.py", repo_type="space", cache_dir=tmp)
        assert open(p, "rb").read() == b"import gradio as gr\n"
    print("ok  space create/upload/list/download (files only; nothing is executed)")

    api.delete_repo(repo_id=repo_id, repo_type="model")
    api.delete_repo(repo_id=ds_id, repo_type="dataset")
    api.delete_repo(repo_id=space_id, repo_type="space")
    print("ok  delete_repo")
    print("\nALL CHECKS PASSED")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        import traceback
        traceback.print_exc()
        sys.exit(1)
