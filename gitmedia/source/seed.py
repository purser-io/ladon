import os, json, urllib.request, tempfile, subprocess, random, io, tarfile, time
E=os.environ.get("LADON_URL","http://127.0.0.1:8080").rstrip("/")

def build_deb(pkg, ver, out):
    """Write a minimal Debian package (ar archive with control and data tarballs)."""
    def tgz(entries):
        buf=io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            for name, data, mode in entries:
                ti=tarfile.TarInfo(name); ti.size=len(data); ti.mode=mode; ti.mtime=int(time.time())
                t.addfile(ti, io.BytesIO(data))
        return buf.getvalue()
    control=f"Package: {pkg}\nVersion: {ver}\nArchitecture: amd64\nMaintainer: Platform Team <platform@example.com>\nDescription: {pkg} utility\n".encode()
    members=[("debian-binary", b"2.0\n"), ("control.tar.gz", tgz([("./control", control, 0o644)])),
             ("data.tar.gz", tgz([(f"./usr/bin/{pkg}", b"#!/bin/sh\necho hi\n", 0o755)]))]
    with open(out,"wb") as f:
        f.write(b"!<arch>\n")
        for name, data in members:
            f.write(f"{name+'/':<16}{int(time.time()):<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode())
            f.write(data)
            if len(data)%2: f.write(b"\n")
os.environ["HF_ENDPOINT"]=E; os.environ["HF_HUB_DISABLE_XET"]="1"; os.environ["HF_HUB_DISABLE_TELEMETRY"]="1"
def call(method, path, body=None, tok=None, raw=None, ctype="application/json"):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req=urllib.request.Request(E+path, data=data, method=method)
    if data is not None: req.add_header("Content-Type", ctype)
    if tok: req.add_header("Authorization","Bearer "+tok)
    try:
        with urllib.request.urlopen(req) as r: b=r.read(); return json.loads(b) if b else {}
    except urllib.error.HTTPError as e:
        print("ERR",method,path,e.code,e.read()[:200]); return None
s=call("POST","/api/login",{"username":"admin","password":"admin123"})["token"]
for g,d,p in [("ml-research","Model training and evaluation team",["read","write"]),("data-eng","Dataset pipelines and curation",["read","write"]),("mission-apps","Inference consumers, read only",["read"])]:
    call("POST","/api/groups",{"name":g,"description":d,"permissions":p},s)
for u,e,role,gs in [("alice","alice@example.com","user",["ml-research"]),("bob","bob@example.com","user",["data-eng"]),("carol","carol@example.com","viewer",["mission-apps"]),("dave","dave@example.com","admin",["ml-research","data-eng"])]:
    call("POST","/api/users",{"username":u,"email":e,"password":"Passw0rd!demo","role":role,"groups":gs},s)
tok=call("POST","/api/token",{"name":"ci-pipeline","scopes":["read","write","delete"]},s)["token"]
call("POST","/api/token",{"name":"notebook-readonly","scopes":["read"]},s)
from huggingface_hub import HfApi
HfApi._validate_yaml=lambda self,*a,**k: None
api=HfApi(endpoint=E, token=tok)
tmp=tempfile.mkdtemp()
def w(p, content):
    full=os.path.join(tmp,p); os.makedirs(os.path.dirname(full),exist_ok=True)
    mode="wb" if isinstance(content,bytes) else "w"
    open(full,mode).write(content); return full
models=[("ml-research","sentinel-vit-base","Vision transformer fine-tuned for overhead imagery",3),
        ("ml-research","llama-3.1-8b-instruct-ft","Instruction-tuned 8B for field reports",6),
        ("admin","whisper-small-tactical","Speech-to-text tuned for noisy radio audio",4),
        ("data-eng","bert-ner-entities","Named-entity tagger for intel summaries",2),
        ("ml-research","yolo-v8-drone","Object detector for UAS feeds",5)]
for ns,name,desc,mb in models:
    rid=f"{ns}/{name}"
    call("POST","/api/repositories",{"name":name,"namespace":ns,"type":"model","description":desc,"private":name.startswith("llama")},tok)
    d=os.path.join(tmp,name); os.makedirs(d,exist_ok=True)
    open(f"{d}/README.md","w").write(f"# {name}\n\n{desc}.\n")
    open(f"{d}/config.json","w").write(json.dumps({"architectures":["AutoModel"],"hidden_size":768,"num_hidden_layers":12},indent=2))
    open(f"{d}/tokenizer.json","w").write(json.dumps({"version":"1.0","model":{"type":"BPE"}}))
    open(f"{d}/generation_config.json","w").write('{"max_new_tokens": 512}')
    open(f"{d}/model.safetensors","wb").write(os.urandom(mb*1024*1024))
    if mb>4: open(f"{d}/model-00002-of-00002.safetensors","wb").write(os.urandom(2*1024*1024))
    api.upload_folder(folder_path=d, repo_id=rid, repo_type="model", commit_message="initial upload")
for ns,name,desc in [("data-eng","fmv-annotations-2026","Labeled full-motion video frames"),("data-eng","radio-transcripts","Paired audio and transcripts")]:
    call("POST","/api/repositories",{"name":name,"namespace":ns,"type":"dataset","description":desc},tok)
    d=os.path.join(tmp,name); os.makedirs(d+"/data",exist_ok=True)
    open(f"{d}/README.md","w").write(f"# {name}\n\n{desc}.\n")
    for i in range(3): open(f"{d}/data/train-0000{i}-of-00003.parquet","wb").write(os.urandom(1500*1024))
    open(f"{d}/data/validation.parquet","wb").write(os.urandom(400*1024))
    api.upload_folder(folder_path=d, repo_id=f"{ns}/{name}", repo_type="dataset")
call("POST","/api/repositories",{"name":"triage-demo","namespace":"admin","type":"space","description":"Gradio demo for the triage model"},tok)
d=os.path.join(tmp,"space"); os.makedirs(d,exist_ok=True)
open(f"{d}/app.py","w").write("import gradio as gr\n\ngr.Interface(lambda x: x, 'text', 'text').launch()\n")
open(f"{d}/requirements.txt","w").write("gradio\n")
api.upload_folder(folder_path=d, repo_id="admin/triage-demo", repo_type="space")
# remotes (offline sandbox: they exist but won't fetch)
call("POST","/api/remotes",{"name":"huggingface","type":"huggingface","url":"https://huggingface.co","description":"Pull-through cache of the public Hub","metadataTTL":3600,"priority":10,"syncInterval":86400},s)
call("POST","/api/remotes",{"name":"ubuntu","type":"apt","url":"http://archive.ubuntu.com/ubuntu","description":"Ubuntu archive mirror"},s)
# apt hosted
call("POST","/api/apt/repos",{"name":"internal","description":"Internal tooling packages"},s)
for pkg,ver in [("ladon-cli","1.0.0"),("model-sync-agent","0.4.2"),("gpu-healthcheck","2.1.0")]:
    out=os.path.join(tmp,f"{pkg}_{ver}_amd64.deb"); build_deb(pkg, ver, out)
    call("PUT",f"/apt/internal/upload/{os.path.basename(out)}?distribution=jammy&component=main",raw=open(out,"rb").read(),tok=tok,ctype="application/vnd.debian.binary-package")
# a little download traffic for metrics
for ns,name,_,_ in models:
    for _ in range(random.randint(2,6)):
        try: api.hf_hub_download(f"{ns}/{name}","config.json",cache_dir=os.path.join(tmp,"c"),force_download=True)
        except Exception as e: print("dl",e)
print("seeded")
