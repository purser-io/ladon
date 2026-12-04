import os, json, urllib.request, tempfile, time
os.environ["HF_HUB_DISABLE_XET"]="1"; os.environ["HF_HUB_DISABLE_TELEMETRY"]="1"; os.environ["HF_HUB_DISABLE_PROGRESS_BARS"]="1"
E=os.environ.get("LADON_URL","http://127.0.0.1:8080").rstrip("/"); os.environ["HF_ENDPOINT"]=E
req=urllib.request.Request(E+"/api/login",data=json.dumps({"username":"admin","password":"admin123"}).encode(),headers={"Content-Type":"application/json"},method="POST")
s=json.load(urllib.request.urlopen(req))["token"]
req=urllib.request.Request(E+"/api/token",data=json.dumps({"name":"edge-sync","scopes":["read","write"]}).encode(),headers={"Content-Type":"application/json","Authorization":"Bearer "+s},method="POST")
tok=json.load(urllib.request.urlopen(req))["token"]
from huggingface_hub import HfApi, snapshot_download
HfApi._validate_yaml=lambda self,*a,**k: None
api=HfApi(endpoint=E,token=tok)
print("whoami:", api.whoami()["name"])
url=api.create_repo("admin/yolo-v8-drone-edge", exist_ok=True)
print("create_repo:", url)
src=snapshot_download("ml-research/yolo-v8-drone", endpoint=E, token=tok, cache_dir=tempfile.mkdtemp())
t=time.time()
info=api.upload_folder(folder_path=src, repo_id="admin/yolo-v8-drone-edge", commit_message="edge build")
print("upload_folder: %d files in %.2fs" % (len(os.listdir(src)), time.time()-t))
print("commit:", info.oid[:12])
print("files:", sorted(api.list_repo_files("admin/yolo-v8-drone-edge")))
