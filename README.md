# Ladon

> *Ladon* (Λάδων) is the serpent-dragon of Greek myth who coiled around the
> tree of the Hesperides and guarded its golden apples, never sleeping.

Ladon guards a different hoard: your models, datasets, Debian packages and
the external pieces they depend on. It keeps one copy of everything, hands it
out to anyone who is allowed to have it, fetches what it does not have yet
from the outside world, and can carry the whole collection across an air gap.

A lightweight, self-hosted artifact server that speaks the HuggingFace Hub
API. `huggingface_hub`, `hf`/`huggingface-cli`, `transformers` and anything
else that honours `HF_ENDPOINT` can push and pull models, datasets and spaces
from it. Files are stored once in a content-addressable blob store and large
files go through the git-lfs batch protocol, so multi-gigabyte weights upload
and download without buffering in memory.

## About the name

In the myth, Ladon is the many-headed serpent wound around the tree that bore
the golden apples, set there by Hera to keep watch day and night. The
Hesperides tended the garden; Ladon made sure nothing left it without leave.
Heracles eventually took the apples, and Hera placed Ladon among the stars as
the constellation Draco.

The fit is deliberate:

- **A guarded hoard.** The server's job is to hold valuable things, models and
  packages, and to release them only to authorised users and groups.
- **Never sleeps.** Scheduled syncs, garbage collection and pull-through
  caches keep the collection current without anyone watching.
- **Many heads.** One server, several faces: the HuggingFace Hub API, APT
  repositories, a PyPI proxy, a file mirror and a web UI.
- **A lizard at heart.** The Junkyard Labs mascot is a lizard guarding its
  scrap heap, and the Junkyard theme's backdrop shows exactly that.

The mark shows exactly that: the serpent-dragon coiled around a single
golden apple, its head bent down to watch it.

![Ladon](frontend/public/brand/ladon-mark-192.png)

The built-in mark is drawn from the theme's colours, so it follows the
Neutral, Junkyard and Grid themes, light and dark mode, and any accent
colour an administrator sets; an uploaded logo replaces it, and the
favicon follows whichever is in use. Static files live in
`frontend/public/brand` (served at `/brand/...`): SVGs with a dark, light,
Junkyard or Grid tile, a single-colour SVG, and PNGs at 512, 192, 180 and
32 px. They are generated from one drawing by
`frontend/scripts/build-brand.py`, which is the place to edit the design.

Ladon is pronounced *LAY-don*. The command, container image, Helm chart and
Kubernetes resources are all named `ladon`.

## What works

- Repositories of type model, dataset and space, with namespaces and
  public/private visibility
- `create_repo`, `upload_file`/`upload_folder`, `create_commit` (add, delete
  file, delete folder), `hf_hub_download`, `snapshot_download`,
  `list_repo_files`, `list_repo_tree`, `repo_info`, `update_repo_settings`,
  `delete_repo`, `whoami`
- Regular and LFS uploads with SHA-256 deduplication across repositories
- Real `ETag`, `X-Repo-Commit` and `Range` support on downloads, so client
  caches behave exactly as they do against huggingface.co
- Users, groups, scopes (`read`, `write`, `delete`, `admin`), API tokens and
  session logins, with a JSON audit log
- Prometheus metrics at `/metrics` and a JSON summary for the dashboard
- A React web UI: repositories, model browser, file list with download and
  delete, client usage snippets, API tokens, users, groups, per-repository
  group access (admin), and branding (instance name, tagline, logo, accent
  colour, three themes: Neutral, Junkyard, Grid, each with a backdrop that
  ships with the app, or a custom backdrop image)
- **Remote repositories** (pull-through caches) of huggingface.co or any
  other Hub compatible server: metadata is refreshed on a TTL, files are
  fetched on first request and served locally afterwards; admin "sync now"
  and per-remote sync schedules keep caches fresh
- **APT repositories** for Debian and Ubuntu: hosted repositories you upload
  `.deb` files to (indexes generated and GPG-signed on every change), and
  pull-through caches of upstream archives such as archive.ubuntu.com
- **Single sign-on** with OpenID Connect (Keycloak and Authentik presets,
  any generic provider), group and admin mapping, configured by an
  administrator in the UI
- **Storage backends**: local disk, NFS/EFS shared volumes with several
  replicas, or S3 for blobs; blob garbage collection on a schedule
- **Air-gapped transfer**: export whole sources (APT mirrors, caches,
  repositories) as size-capped bundles to a directory or S3 bucket, with
  saved export profiles that each keep their own delta, and import them on
  an isolated instance that serves the mirrors offline
- **Vulnerability gate**: Trivy and Grype check every APT and PyPI package
  before it is pulled through, mirrored or served; critical and high
  findings from either scanner refuse the package and purge held copies,
  and the version that fixes it is located and kept available
- **Model dependencies**: declare the Hub kernels, tokenizer files and
  Python packages a model needs (gpt-oss preset included), cache them
  through remotes, a URL file mirror and a PyPI proxy, and point clients
  at this server; server-side import of complete repositories from the Hub
- **Custom certificate authorities** for outbound TLS, reloaded live
- A hardened container image on Chainguard Wolfi, with a Helm chart and
  kustomize manifests for Kubernetes

## What does not exist yet

- Hosting your own Python packages, Maven, npm, Docker or RPM. HuggingFace
  and APT are the hosted formats; PyPI is proxy-only.
- Branches, tags and pull requests. Every repository has a single `main`
  branch; the commit id is a hash of the current tree. Remote caches mirror
  the upstream's `main` only.
- SMTP notifications, rate limiting, SAML.

## Quick start

Requirements: Go 1.26+, Node 22+ for the UI, Python with `huggingface_hub`
for the end-to-end script. Docker, Helm and kubectl for images and
Kubernetes.

```bash
make run                      # http://localhost:8080, data in ./data
make ui-dev                   # http://localhost:3000, calls :8080
```

The first start creates an `admin` user. The password comes from
`HF_ADMIN_PASSWORD`, defaulting to `admin123` with a warning in the log.
Set `JWT_SECRET` as well or sessions will not survive a restart.

Verify with the real client:

```bash
make e2e                      # runs scripts/e2e_huggingface.py
```

### Using it from Python

```python
import os
os.environ["HF_ENDPOINT"] = "http://localhost:8080"

from huggingface_hub import HfApi
api = HfApi(token="hf_...")                # token from POST /api/token
api.create_repo("team/bert-finetuned", repo_type="model", private=True)
api.upload_file(path_or_fileobj="model.safetensors", path_in_repo="model.safetensors",
                repo_id="team/bert-finetuned")
path = api.hf_hub_download("team/bert-finetuned", "model.safetensors")
```

### Getting a token

```bash
TOKEN=$(curl -s -X POST localhost:8080/api/login -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"admin123"}' | jq -r .token)
curl -s -X POST localhost:8080/api/token -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"name":"laptop","scopes":["read","write"]}'
```

The returned `hf_...` value is a long-lived API token; use it with
`hf auth login` or as `HF_TOKEN`.

## Configuration

Everything is read from the environment. See [`.env.example`](.env.example).

| Variable | Default | Purpose |
|---|---|---|
| `HF_STORAGE_DIR` | `./data` | Metadata root (and local blobs); see Storage backends |
| `HF_STORAGE_BACKEND` | `local` | `local`, `nfs` or `s3` |
| `HF_HOST` / `HF_PORT` | `0.0.0.0` / `8080` | Listen address |
| `HF_PUBLIC_URL` | derived from request | Base URL for LFS upload links and commit URLs |
| `JWT_SECRET` | random per start | Session signing key; set it in production |
| `JWT_EXPIRY` | `24h` | Session lifetime |
| `HF_ADMIN_USER` / `HF_ADMIN_PASSWORD` | `admin` / `admin123` | Bootstrap admin, only used when no users exist |
| `HF_ALLOW_ANONYMOUS_READ` | `true` | Unauthenticated reads of public repositories |
| `CORS_ALLOW_ORIGIN` | `*` | Allowed browser origin(s), comma separated |
| `HF_LFS_THRESHOLD` | `1048576` | Bytes above which uploads use LFS |
| `HF_STATIC_DIR` | unset | Serve a built UI from this directory |
| `HF_GC_INTERVAL` / `HF_GC_GRACE` | unset / `24h` | Scheduled blob garbage collection and minimum blob age |
| `HF_EXPORT_SPLIT_BYTES` | `2147483648` | Default part size for export bundles |
| `HF_TRIVY_PATH`, `HF_GRYPE_PATH` | on `PATH` (set in the image) | Vulnerability scanner binaries |
| `HF_VULN_DIR` | `$HF_STORAGE_DIR/vuln` | Scanner databases (about 6 GB) and the gate's state |
| `HF_VULN_GATE` | (on) | `off` starts a new installation with the vulnerability gate disabled |
| `<NAME>_FILE` | unset | For `JWT_SECRET`, `HF_ADMIN_PASSWORD`, `HF_S3_ACCESS_KEY`, `HF_S3_SECRET_KEY` and `HF_S3_SESSION_TOKEN`: read the value from this file instead (Docker/Kubernetes secrets) |
| `HF_CA_CERTS` | unset | Extra CA certificate files or directories (PEM) trusted for outbound TLS, reloaded on change |
| `HF_SYNC_TICK` | `1m` | How often scheduled remote syncs are checked (`0` disables the scheduler) |
| `AUDIT_LOG_DIR` | `$HF_STORAGE_DIR/audit` | Audit log location |

### Storage backends

`HF_STORAGE_DIR` always holds metadata: users, tokens, settings, repository
indexes, generated APT indexes, audit log. Where file *contents* (blobs)
live is chosen with `HF_STORAGE_BACKEND`:

| Backend | Setting | Notes |
|---|---|---|
| `local` (default) | blobs under `$HF_STORAGE_DIR/cas` | Single disk or PVC. |
| `nfs` | same as local, `HF_STORAGE_DIR` on an NFS/EFS mount | Startup verifies the directory is writable, warns when hard links are unsupported, and with `HF_STORAGE_REQUIRE_MOUNT=true` refuses to start unless it is a mount point. |
| `s3` | `HF_S3_BUCKET` plus credentials | AWS S3 or any S3-compatible store (MinIO, Ceph). Blobs are keyed by SHA-256; a local cache under `HF_S3_CACHE_DIR` (default `$HF_STORAGE_DIR/cache`, bounded by `HF_S3_CACHE_MAX_BYTES`, default 10 GiB) keeps written and recently read blobs. |

S3 variables: `HF_S3_ENDPOINT` (empty for AWS; `http://minio:9000` for
MinIO), `HF_S3_REGION`, `HF_S3_BUCKET` (created if missing and permitted),
`HF_S3_PREFIX`, `HF_S3_ACCESS_KEY`/`HF_S3_SECRET_KEY` (omit to use the AWS
credential chain: environment, shared files, instance or pod role),
`HF_S3_USE_SSL`, `HF_S3_PATH_STYLE` (defaults on when an endpoint is set),
`HF_S3_CACHE_READS`. The health endpoint reports the active backend.

Blob contents never change (content addressed), so switching backends is a
copy of `cas/sha256/<ab>/<hash>` files to `<prefix>sha256/<hash>` objects or
back; metadata needs no conversion.

### Storage layout

```
$HF_STORAGE_DIR/
  cas/sha256/ab/abcd...        blobs, named by SHA-256
  model/<namespace>/<name>/    one directory per repository
    config.json                metadata (visibility, commit sha, timestamps)
    index.json                 path -> {sha256, size}
    main/...                   working tree (hard links into cas/)
  dataset/..., space/...
  remotes/<remote>/<type>/<ns>/<name>/   HuggingFace pull-through caches
  remotes/<remote>/apt/...               APT pull-through caches
  apt/signing.key, apt/repos/<name>/     hosted APT repositories (pool/, dists/)
  transfer/transfer.json, exports/       export/import state and the default bundle directory
  files/<collection>.json                external file mirror (dependencies of kind url)
  deps/<type>__<ns>__<name>.json         last dependency fetch report per repository
  remotes/<name>/pypi/                   PyPI proxy caches (project indexes, file metadata)
  oidc.json                              single sign-on configuration (contains the client secret)
  users.json, groups.json, tokens.json, settings.json, remotes.json
  audit/audit.log              JSON lines
```

Back up the whole directory; it is self-contained.

## Model dependencies (kernels, tokenizer files, Python packages)

Models such as OpenAI's gpt-oss need more than their own files at runtime:
transformers fetches Triton and flash-attention kernels from other Hub
repositories through the `kernels` package, the harmony response format
downloads tiktoken encodings from an OpenAI URL, and the model card
installs packages from PyPI and extra indexes. Each repository can declare
those as **dependencies** (Dependencies tab on the repository page, or
`GET/PUT /api/repositories/{ns}/{name}/dependencies`) and have them cached
on this server:

| Kind | What happens on fetch | How clients use it |
|---|---|---|
| `hub` | every file of the upstream repository is cached through a HuggingFace remote | `HF_ENDPOINT=<server>/remotes/<remote>` (the `kernels` package and `huggingface_hub` honour it) |
| `url` | the file is downloaded into a named collection and served at `/files/<collection>/<path>` | `TIKTOKEN_ENCODINGS_BASE=<server>/files/tiktoken` for openai-harmony; the Python `tiktoken` package reads only its cache, so copy the file to `$TIKTOKEN_CACHE_DIR/<sha1 of the original URL>` (the UI prints the exact command) |
| `pip` | the project's files for one version (or the latest) are cached through a PyPI remote | `PIP_INDEX_URL=<server>/pypi/<remote>/simple/` |

`POST .../dependencies/fetch` runs the fetch as a background job
(`GET /api/jobs/{id}`); the tab shows per-dependency state (cached,
partial, missing, error) and a ready-to-copy environment snippet. A
**gpt-oss preset** adds the known set (`kernels-community/gpt-oss-triton-kernels`,
`vllm-flash-attn3`, `megablocks`, `liger-kernels`, `rotary`, the Apple and
ROCm attention kernels, the `o200k_base` and `cl100k_base` tiktoken files,
and the `kernels`, `openai-harmony`, `triton`, `transformers` packages); it
is suggested automatically when `config.json` says `model_type: gpt_oss`.
Writers may add Hub and pip dependencies; URL dependencies are admin only
because the server fetches them.

**PyPI remotes** (`type: pypi`) are pull-through caches of any PEP 503
index: `https://pypi.org/simple`, an extra index such as
`https://wheels.vllm.ai/gpt-oss`, or a private devpi. Project pages are
served at `/pypi/<name>/simple/<project>/` (HTML and the PEP 691 JSON API)
with file links rewritten to this server; distribution files are fetched
on first use, verified against the index's sha256, and kept. Use several
with `PIP_EXTRA_INDEX_URL`. "Sync now" and schedules revalidate cached
project pages.

**Importing a model from the Hub** (Repositories → Import, or
`POST /api/repositories/import {"source": "openai/gpt-oss-20b"}`) now runs
on the server: every file is mirrored through the configured HuggingFace
remote into a hosted repository, as a job with progress, so multi-gigabyte
checkpoints and nested folders such as `original/` arrive complete.
`include` and `exclude` glob patterns (huggingface-cli style, e.g.
`"exclude": ["original/*", "metal/*"]`) select files, `overwrite: true`
completes or refreshes an existing copy reusing cached files, the job
refuses to start when the selected files do not fit on the storage volume,
and `DELETE /api/jobs/{id}` stops a running job.

## Spaces

A Space on this server is a plain file repository under `/spaces/<ns>/<name>`,
exactly like a model or dataset: `create_repo(repo_type="space", space_sdk=...)`,
`upload_folder`, `snapshot_download`, `list_spaces` and the rest of the
generic routes work, and the Spaces filter on the Repositories page lists
them. Use it to version an app's code and assets next to the models it
serves. **Nothing is executed**: there is no Gradio or Streamlit runtime,
the `space_sdk` argument is accepted and ignored, and Hub-only calls such
as `restart_space`, `pause_space`, `request_space_hardware`,
`add_space_secret` and `add_space_variable` return 404.

## Remote repositories (pull-through)

Add an upstream under Settings → Remotes (admins only) or with the API:

```bash
curl -X POST localhost:8080/api/remotes -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"huggingface","url":"https://huggingface.co","token":"hf_optional_upstream_token"}'
```

Two ways to use it, as a virtual repository or as a pinned remote:

- **Transparent.** Keep `HF_ENDPOINT` pointed at this server. A repository
  that does not exist locally is looked up on every enabled remote in
  priority order. The first request fetches metadata and streams the file
  to the client while storing it; later requests are cache hits (see the
  `X-Cache` response header). Local repositories always win over remotes.
- **Pinned.** Point a client at one remote only:
  `HF_ENDPOINT=http://localhost:8080/remotes/huggingface`. Only that
  upstream is consulted and only its cache is listed.

Details: metadata (commit id and file list) is refreshed after
`metadataTTL` seconds (default 600) and served stale if the upstream is
down; cached files survive until the admin purges the remote or evicts a
repository. When the upstream commit changes, cached files for that
repository are discarded. `Range` requests on files not yet cached are
proxied without caching. An upstream token is stored on the server and
used for every fetch, so everything it can reach becomes readable here.
Cached repositories are read-only and cannot be restricted to groups.

## APT repositories (Debian/Ubuntu)

### Hosted

Create a repository (admin) and upload `.deb` files (write scope). Indexes
for each distribution are regenerated and signed on every upload or
removal; `Architecture: all` packages appear in every architecture index.

```bash
curl -X POST localhost:8080/api/apt/repos -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"name":"internal","description":"Our tools"}'
curl -u token:$TOKEN -T ./hello_1.0-1_amd64.deb \
  "localhost:8080/apt/internal/upload/hello.deb?distribution=jammy&component=main"
```

On a client machine:

```bash
curl -fsSL http://localhost:8080/apt/public.key | sudo gpg --dearmor -o /etc/apt/keyrings/ladon.gpg
echo "deb [signed-by=/etc/apt/keyrings/ladon.gpg] http://localhost:8080/apt/internal jammy main" \
  | sudo tee /etc/apt/sources.list.d/internal.list
sudo apt update && sudo apt install hello
```

Private repositories need credentials in `/etc/apt/auth.conf.d/`: use
`login token` and an API token as the password. The signing key is created
on first start at `$HF_STORAGE_DIR/apt/signing.key`; back it up with the
rest of the data.

### Cached upstream archives

Add a remote of type `apt` (Settings → Remotes, or
`POST /api/remotes {"name":"ubuntu","type":"apt","url":"http://archive.ubuntu.com/ubuntu"}`)
and point machines at it:

```
deb http://localhost:8080/apt/ubuntu jammy main restricted universe multiverse
deb http://localhost:8080/apt/ubuntu jammy-updates main restricted universe multiverse
deb http://localhost:8080/apt/ubuntu jammy-security main restricted universe multiverse
```

Upstream `InRelease` signatures are passed through unchanged, so the
distribution's own keyring keeps verifying them. Files under `pool/` and
`by-hash/` are cached forever; `dists/` indexes are revalidated with
conditional requests after the remote's TTL and served stale if the
upstream is down. Hosted repositories and APT remotes share the `/apt/<name>`
namespace, so names are unique across both.


#### Full mirrors (Ubuntu, NVIDIA CUDA, DGX, container toolkit)

A pull-through remote stores only what clients ask for. Give an APT remote
**mirror** settings and each sync downloads every package of the selected
suites instead, verifies it against the signed indexes, and only then
switches clients to the new indexes, so apt never sees an index that points
at a package the server does not have. Machines can then install anything
from those suites without internet access.

```json
{"name": "ubuntu", "type": "apt", "url": "http://archive.ubuntu.com/ubuntu", "syncInterval": 21600,
 "mirror": {"suites": ["noble", "noble-updates", "noble-backports"],
            "components": ["main", "restricted", "universe", "multiverse"],
            "architectures": ["amd64"], "keepKernels": 2}}
```

| Setting | Meaning |
|---|---|
| `suites` | Names under `dists/`; with `flat`, directories holding a flat repository's Release (NVIDIA style), `.` for the root |
| `components`, `architectures` | What to mirror; empty components means all; `amd64` by default; `all` packages are included |
| `keepKernels` | Keep the newest N kernel ABIs per kernel line (`linux-*`, `linux-restricted-modules-*`, ...) |
| `keepVersions` | Keep the newest N versions of each package (Debian version ordering) |
| `concurrency` | Parallel downloads (default 6, max 32) |

Indexes are served exactly as the vendor signed them, so clients keep the
stock Ubuntu or NVIDIA keys. Retention therefore only limits what is
downloaded ahead of time: older versions stay listed and are fetched on
demand while the server is online. Repositories that publish only a
clear-signed `InRelease` or only SHA512 hashes (the NVIDIA container
toolkit) are handled. Index files requested by digest (`by-hash`) are
served straight from the blob store. A sync that would not fit on a local
volume is refused before it downloads anything, a failed or tampered
download keeps the previous snapshot, and package files that drop out of
the selection are pruned and reclaimed by garbage collection.

Settings → Remotes has presets for the common cases. Approximate amd64 sizes
measured in November 2026:

| Preset | Everything | With the preset's retention |
|---|---|---|
| Ubuntu archive + security, 20.04 to 26.04, all components | 2.5 TB | 0.74 TB (2 kernels per line) |
| NVIDIA CUDA for Ubuntu 20.04 to 26.04 (flat) | 1.5 TB | 0.44 TB (2 versions per package) |
| NVIDIA DGX BaseOS focal, jammy, noble (one remote each) | 0.8 GB | 0.7 GB |
| NVIDIA container toolkit (flat) | 0.2 GB | 26 MB (3 versions) |

Client lines:

```
deb [signed-by=/usr/share/keyrings/cuda-archive-keyring.gpg] http://ladon/apt/nvidia-cuda/ubuntu2404/x86_64/ /
deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg] http://ladon/apt/nvidia-container-toolkit/amd64 /
deb http://ladon/apt/nvidia-dgx-noble noble common dgx      # DGX OS ships the key
```

NVIDIA's `cuda-keyring` package (itself in the CUDA mirror) installs the
key and a source entry pointing at NVIDIA. On machines without internet,
point that entry at Ladon instead:

```bash
sudo sed -i 's#https://developer.download.nvidia.com/compute/cuda/repos#http://ladon/apt/nvidia-cuda#' \
  /etc/apt/sources.list.d/cuda-*.list
```

Measured on a test mirror (November 2026, amd64, retention as in the
presets): Ubuntu archive 300,184 packages / 714 GB, Ubuntu security
39,651 / 197 GB, CUDA 11,025 / 450 GB, DGX BaseOS and container toolkit
under 1 GB; about 990 GB on disk after deduplication. Stock 20.04 to 26.04
clients with no internet route updated and installed packages, kernel
headers, the CUDA runtime and the container toolkit entirely from the
mirrors.

#### Using it as the Ubuntu mirror for every LTS release

Create two APT remotes, `ubuntu` (`http://archive.ubuntu.com/ubuntu`) and
`ubuntu-security` (`http://security.ubuntu.com/ubuntu`); one pair serves
20.04 (focal), 22.04 (jammy), 24.04 (noble) and 26.04 (resolute), including
`-updates`, `-backports` and `-security`. Clients keep the stock Ubuntu
keyring: Ladon passes the archive's signed indexes through unchanged.

```bash
L=http://ladon.example.com/apt
# 20.04 and 22.04: /etc/apt/sources.list   24.04 and later: /etc/apt/sources.list.d/ubuntu.sources
sudo sed -i -e "s#http://archive.ubuntu.com/ubuntu#$L/ubuntu#g" \
            -e "s#http://security.ubuntu.com/ubuntu#$L/ubuntu-security#g" \
            /etc/apt/sources.list /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null
sudo apt-get update
```

Only what clients request is stored. A first `apt-get update` per release
takes one to two minutes while the indexes are fetched, later ones about a
second; give `ubuntu-security` a short sync interval so security fixes are
visible promptly.

## Authorization model

| Caller | Can |
|---|---|
| anonymous | read public repositories (when `HF_ALLOW_ANONYMOUS_READ=true`) |
| `read` | the above plus private repositories |
| `write` | create repositories, upload, commit, change visibility, mint tokens |
| `delete` | delete files and repositories |
| `admin` | manage users, groups, settings, read the audit log |

Scopes come from the user, their groups, and are capped by the API token
used. Disabled users are rejected everywhere.

A repository can additionally be **restricted to groups** (Access tab on
the repository page, admins only, or `PUT /api/repositories/{ns}/{name}/groups`).
When the list is non-empty, only members of those groups and administrators
can read a private repository or upload to, change or delete any
repository; public repositories stay readable by everyone. An empty list
means every user with the matching scope.

## API

HuggingFace compatible routes (under `/api` unless noted):

| Route | Notes |
|---|---|
| `POST /login`, `GET /whoami-v2` | session login, identity |
| `GET/POST/DELETE /token`, `/tokens/{id}` | API tokens |
| `POST /repos/create`, `DELETE /repos/delete`, `DELETE /repos/{type}/{ns}/{name}` | repositories |
| `GET /{models,datasets,spaces}` | list, `?search=&author=&limit=&full=true` |
| `GET /{type}s/{ns}/{name}[/revision/{rev}]` | info with `siblings` and `sha` |
| `PUT /{type}s/{ns}/{name}/settings` | `{"private": bool}` or `{"visibility": "private"}` |
| `GET /{type}s/{ns}/{name}/tree/{rev}[/{path}]` | `?recursive=true` |
| `GET/HEAD /{type}s/{ns}/{name}/resolve/{rev}/{path}` | also at the root, e.g. `/{ns}/{name}/resolve/main/x` |
| `POST /{type}s/{ns}/{name}/preupload/{rev}` | decides regular vs LFS |
| `POST /{type}s/{ns}/{name}/commit/{rev}` | NDJSON commit payload |
| `POST /{ns}/{name}.git/info/lfs/objects/batch` (root) | git-lfs batch; upload links carry a signed grant |
| `PUT /lfs/upload/{oid}`, `POST /lfs/verify` | LFS object transfer |
| `POST /upload/{type}/{ns}/{name}/{path}` | raw-body upload used by the UI |
| `DELETE /{type}s/{ns}/{name}/files/{path}` | delete one file |

Administrative routes, mounted under both `/api` and `/v1`:

| Route | Notes |
|---|---|
| `GET /health` | also at the root; `/metrics` at the root is Prometheus |
| `/users`, `/users/{name}`, `/users/{name}/groups/{group}` | user CRUD and membership |
| `/groups`, `/groups/{name}` | group CRUD |
| `/repositories`, `/repositories/{ns}/{name}` | cross-type repository list |
| `PUT /repositories/{ns}/{name}/groups` | `{"groups": [...]}` restrict to groups (admin) |
| `/remotes`, `/remotes/{name}`, `DELETE /remotes/{name}/cache`, `GET /remotes/{name}/repositories` | remote CRUD (`type`: huggingface, apt or pypi), purge, cached list |
| `/apt/repos`, `/apt/repos/{name}`, `POST /apt/repos/{name}/packages`, `DELETE /apt/repos/{name}/packages/{dist}/{comp}/{arch}/{pkg}/{ver}`, `GET /apt/key` | hosted APT management |
| `GET /apt/{name}/...`, `PUT /apt/{name}/upload/{file}`, `GET /apt/public.key` (root) | apt client routes |
| `POST /blobs`, `GET /blobs/{sha256}` | raw blob access |
| `GET /audit`, `GET /audit/stats` | audit log (admin) |
| `GET /metrics` | JSON dashboard summary |
| `GET /storage`, `POST /storage/gc?dryRun=&grace=` | blob usage, GC report, run collection (admin) |
| `GET/PUT /oidc`, `POST /oidc/test` | single sign-on configuration (admin) |
| `GET /system/certificates` | custom CA certificates currently trusted (admin) |
| `POST /remotes/{name}/sync`, `GET /remotes/{name}/sync` | sync a pull-through cache now, read the last report (admin) |
| `/transfer/destinations[/{name}]`, `POST .../test`, `GET|POST /transfer/exports`, `GET /vulnerabilities`, `GET|PUT /vulnerabilities/policy`, `POST /vulnerabilities/databases/update`, `POST /vulnerabilities/rescan`, `GET /vulnerabilities/remotes/{name}/blocked`, `GET /vulnerabilities/events` (vulnerability gate, admin), `POST /transfer/exports/reset[?chain=]`, `GET /transfer/sources`, `GET|POST /transfer/profiles`, `PUT|DELETE /transfer/profiles/{name}`, `POST /transfer/profiles/{name}/export`, `POST /transfer/profiles/{name}/reset`, `GET /transfer/bundles`, `GET|POST /transfer/imports`, `GET /transfer/jobs[/{id}]` | air-gapped export/import (admin) |
| `/settings[/{section}]` | `general` (branding, public URL), `security`, `notifications` |
| `GET/PUT /repositories/{ns}/{name}/dependencies`, `POST .../dependencies/fetch`, `GET /dependencies/presets` | model dependencies and their cache state |
| `POST /repositories/import` | mirror an upstream repository through a remote (background job) |
| `GET /jobs[?kind=&target=]`, `GET /jobs/{id}[?wait=true]` | background jobs (imports, dependency fetches) |
| `GET /files`, `POST /files/{collection}`, `DELETE /files/{collection}/{path}` | external file mirror (admin); files are served at `/files/{collection}/{path}` (root) |
| `GET /pypi/{remote}/simple/[{project}/]`, `GET /pypi/{remote}/files/{project}/{file}` (root) | PyPI proxy routes |
| `GET /api/branding`, `PUT/DELETE /api/branding/logo`, `PUT/DELETE /api/branding/backdrop` | public branding bundle (name, tagline, accent, theme, logo, backdrop); uploads are admin only |

## Docker

```bash
cp .env.example .env            # set JWT_SECRET and HF_ADMIN_PASSWORD
docker compose up -d --build    # UI and API on http://localhost:8080
```

The image builds the UI and serves it from the Go binary, so one container
is the whole product. Data lives in the `ladon-data` volume.

## Running more than one replica

Replicas can share one data directory. Requirements:

- `HF_STORAGE_DIR` on a volume every replica mounts read-write (EFS, NFS, a
  ReadWriteMany PersistentVolumeClaim). Blobs can stay on that volume or go
  to S3.
- The same `JWT_SECRET` on every replica, otherwise sessions issued by one
  are rejected by another.
- With the S3 backend, point `HF_S3_CACHE_DIR` at a per-replica disk
  (an emptyDir) unless you want the cache shared too.

Writers are serialised with advisory lock files under `.locks/` on the
shared volume (per repository, per account store, per APT repository), and
every replica re-reads `users.json`, `groups.json`, `tokens.json`,
`remotes.json`, `settings.json` and the audit log when another replica
changed them. Prometheus metrics are per replica.

## Garbage collection

Deleting a file or repository, evicting a cache, or an interrupted LFS
upload leaves blobs that nothing references. The collector walks every
index, APT package list and proxy cache, lists the blob store, and deletes
unreferenced blobs older than a grace period (default 24 h, so uploads in
progress are never touched).

- Manual: Settings → Storage shows usage and runs a preview or a real pass;
  or `POST /api/storage/gc?dryRun=true` / `POST /api/storage/gc?grace=1h`.
- Scheduled: set `HF_GC_INTERVAL=24h` (and `HF_GC_GRACE`). Only one replica
  collects at a time; the last report is stored on the shared volume and
  shown on every replica.

## Keeping caches fresh: sync now and scheduled sync

Pull-through caches refresh lazily: an index or repository is re-checked
against the upstream only when a client asks for it after the metadata
TTL. Two admin-only controls make that proactive (Settings → Remotes):

- **Sync now** (`POST /api/remotes/{name}/sync`, status at
  `GET /api/remotes/{name}/sync`). APT remotes revalidate every cached
  index file (`InRelease`, `Release`, `Packages`, …) with conditional
  requests; pool files are immutable and never re-fetched. Model remotes
  re-read upstream metadata for every cached repository; when the upstream
  commit changed the cached tree is reset and, with *re-download cached
  files* on, previously cached files are fetched again so the cache stays
  warm.
- **Scheduled sync**: a per-remote interval (15 min to weekly, or any
  number of seconds ≥ 60 via the API field `syncInterval`). The scheduler
  checks every minute (`HF_SYNC_TICK`); with several replicas a lock file
  under the shared storage ensures one run per remote at a time. The last
  report (checked, updated, removed, failed, errors) is kept at
  `remotes/<name>/sync.json` and shown in the UI, together with the next
  run time.

Offline remotes (air-gapped imports) are never synced. Any future archive
format (RPM, …) plugs into the same syncer.

## Single sign-on (OpenID Connect)

Administrators configure SSO under Settings → Single sign-on (or
`GET/PUT /api/oidc`, `POST /api/oidc/test`). Presets exist for
**Keycloak** and **Authentik**; any OpenID Connect provider that serves
`/.well-known/openid-configuration` works through the generic option.
The login uses the authorization code flow with PKCE; ID tokens are
verified against the provider's JWKS.

| Setting | Meaning |
|---|---|
| Issuer URL | Keycloak: `https://kc.example.com/realms/<realm>`; Authentik: `https://auth.example.com/application/o/<slug>/` |
| Client ID / secret | A confidential client whose redirect URI is `<HF_PUBLIC_URL>/api/auth/oidc/callback` |
| Web UI URL | Where users land after login; empty when the Go server serves the UI |
| Administrator groups | Provider groups whose members become admins (and lose the flag when removed) |
| Default local groups | Local groups every SSO user joins |
| Mirror provider groups | Replace local membership with the provider's groups on every login, creating missing groups |
| Create accounts on first login | Off: only pre-existing local users may sign in through the provider |
| Keep password sign-in | Off: the form is hidden and non-admin password logins are refused; admins keep break-glass access |
| Claims | `preferred_username`, `email`, `groups` by default; the groups claim accepts a dotted path such as `realm_access.roles` |

Keycloak group paths (`/team`) are flattened to `team`. Accounts created
through SSO have no password. The flow endpoints are
`GET /api/auth/oidc` (public status), `GET /api/auth/oidc/login?return_to=`
and `GET /api/auth/oidc/callback`; `return_to` must be on the UI, public or
requesting origin. Behind a reverse proxy set `HF_PUBLIC_URL` so the
redirect URI is correct.

## Air-gapped transfer (export / import)

Everything is admin only, under Settings → Transfer or `/api/transfer/...`.

1. **Destinations.** Where bundle files go: a directory on the server (a
   mounted USB disk or NFS share) or an S3 bucket. Each destination has a
   part size; the built-in `local` destination writes to
   `$HF_STORAGE_DIR/exports` with the instance default
   (`HF_EXPORT_SPLIT_BYTES`, 2 GiB).
2. **Choose sources.** Exports carry whole sources picked by name:
   remotes (APT mirrors, APT pull-through caches, model and PyPI caches),
   repositories and hosted APT repositories. Each kind can also be "all",
   which includes sources added later. Save a selection you export
   repeatedly as an **export profile** (name, sources, destination, part
   size). To carry only some Ubuntu releases, create a mirror remote with
   just those suites and select that remote.
3. **Export.** Writes a bundle: `<id>.tar.partNNNN` files capped at the part
   size, `<id>.manifest.json`, a small `<id>.summary.json` for listings and
   `<id>.sha256`. A bundle holds the complete metadata of its sources and,
   in incremental mode, only the blobs not covered by earlier exports of the
   **same profile or selection**: every profile, every distinct one-off
   selection and "everything" keep separate delta chains, so exporting the
   Ubuntu profile never makes another profile skip blobs. The first export
   of a chain is full; resetting a profile's delta (or all deltas) makes the
   next one full again. Delta sets live in `transfer/deltas/<chain>.json`.
4. **Carry** the files across, or point both instances at the same S3
   bucket (the connected side writes, the isolated side reads).
5. **Import.** Scan a destination or a directory for bundles, pick one
   (the next unimported one is preselected), and apply it. Part checksums
   and every blob's digest are verified; an incremental bundle is refused
   unless its baseline was imported here, unless forced. Imported remotes
   are created as **offline**: they serve what was cached and never contact
   the upstream, and sync is refused. APT mirrors keep their mirror settings
   (suites, components, architectures), so the isolated side shows and
   serves them as mirrors; each import installs the bundle's snapshot
   indexes first and the upstream-signed `Release`/`InRelease` last, then
   drops package files the new snapshot no longer lists. Clients keep the
   upstream signing keys. Hosted APT repositories are republished and
   signed with the importing server's key.

Bundles never contain users, tokens, upstream credentials or signing keys.

### Example: Ubuntu mirrors to an air-gapped network through S3

```bash
# connected side: an S3 destination and a profile holding only the Ubuntu mirrors
curl -X POST localhost:8080/api/transfer/destinations -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"name":"bucket","type":"s3","endpoint":"minio.example:9000",
  "bucket":"airgap","prefix":"ladon/","accessKey":"…","secretKey":"…","useSSL":true,"pathStyle":true}'
curl -X POST localhost:8080/api/transfer/profiles -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"name":"ubuntu","destination":"bucket",
  "selection":{"remotes":["ubuntu","ubuntu-security"],"repositories":[],"aptRepos":[]}}'
# after each sync you want to carry over (first run is full, then changes only)
curl -X POST localhost:8080/api/transfer/profiles/ubuntu/export -H "Authorization: Bearer $TOKEN"

# air-gapped side: the same bucket (read access is enough), then import in order
curl -X POST localhost:8080/api/transfer/destinations -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"name":"bucket","type":"s3", … }'
curl "localhost:8080/api/transfer/bundles?destination=bucket" -H "Authorization: Bearer $TOKEN"
curl -X POST localhost:8080/api/transfer/imports -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"destination":"bucket"}'   # next unimported bundle
```

Clients on the isolated network then use the same `deb` lines as on the
connected side, with the isolated server's address.

One-off exports take the same selection, or omit it for everything:

```bash
curl -X POST localhost:8080/api/transfer/exports -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"destination":"usb","mode":"incremental","label":"week 42",
  "selection":{"remotes":["nvidia-cuda"],"repositories":["models/acme/llm"],"aptRepos":[]}}'
# air-gapped side
curl "localhost:8080/api/transfer/bundles?path=/media/usb/bundles" -H "Authorization: Bearer $TOKEN"
curl -X POST localhost:8080/api/transfer/imports -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"path":"/media/usb/bundles"}'
```

Jobs run in the background; poll `GET /api/transfer/jobs/{id}?wait=true`.

## Vulnerability gate (Trivy and Grype)

Settings → Vulnerabilities, or `/api/vulnerabilities/...` (admin only). The
gate ships **on** and strict: enforce, block `critical` and `high`, both
scanners, block even when no fix exists, and refuse to serve when no
verdict can be produced. A new server answers package requests with `503`
until the scanner databases have been downloaded (a few minutes). Set
`HF_VULN_GATE=off` to start a new installation with the gate off; once a
policy has been saved, the saved policy decides.

**What is checked, and how**

| Source | How it is reviewed |
|---|---|
| APT remotes and mirrors of Ubuntu and Debian | The suite's `Packages` indexes become an inventory (package, version, source package, release) that both scanners match against the distribution's advisories. Nothing is downloaded to decide. |
| APT remotes without advisories (NVIDIA, Docker and other vendor repositories) and uploads to hosted APT repositories | No advisories exist for these, so each package is fetched, unpacked and inventoried (Go binaries, Python and Node packages, JARs), and that inventory is scanned. A package that cannot be inspected (not a valid package, or over the optional size limit) is refused. |
| PyPI remotes | Every version a project index lists is matched against the Python advisories. |
| Model, dataset and space repositories | Not scanned: neither scanner has anything to say about model weights. |

A package is refused when **either** scanner reports a finding at a gated
severity (they rate differently; the stricter one wins). Findings are
merged per CVE, GHSA ids become aliases.

**Never pulled through.** A pull-through APT remote reviews an index
before the first package listed in it is fetched (indexes are reviewed in
the background as `apt-get update` passes through). A refused package gets
`403` with the reason, and the request never reaches the upstream. A
package that is not listed in any index of the remote has no verdict and
is refused as well. While a review is still running, or when a scanner or
its database is missing, the answer is `503` with `Retry-After`, never an
unchecked package (unless fail-open is switched on). For PyPI, refused
versions are simply left out of the project index, so `pip install foo`
resolves to the newest version that is allowed; a pinned refused version
gets `403`.

**Never kept.** A mirror sync reviews each suite before downloading, so
refused packages are never fetched, and retention (`keepKernels`,
`keepVersions`) then keeps the newest versions that are *allowed*.
Databases are refreshed on a schedule (12 hours by default); when they
change, or the policy does, everything held is re-checked and files that
are now refused are purged (their blobs go at the next garbage
collection). Mirror indexes are signed by the upstream and stay as they
are: they may list a version this server refuses to serve.

**Fixed versions.** For each refused package the gate takes the fixed
version the scanners state and checks that a version at or above it,
itself allowed, is offered by a remote on this server. If none is, it
looks in the release's `-updates` and `-security` pockets on the same
upstream. For a pull-through remote the fixed package is fetched into the
cache once somebody asked for the refused one; for PyPI the matching file
of the fixed version (same wheel tags, or the sdist) is fetched. For a
mirror that does not include the pocket holding the fix, the report says
which suite to add. Refusals name the version to use:

```
libssl3 3.0.2-0ubuntu1 is blocked by vulnerability policy: CVE-2022-3602 (high),
CVE-2022-3786 (high), CVE-2023-0286 (high), and 2 more; use 3.0.2-0ubuntu1.30 from ubuntu
```

**Things to know before enforcing**

- Blocking findings that have no fix refuses packages nothing can replace.
  With current data this includes most distribution kernels (Grype rates a
  number of unfixed kernel CVEs high). Either accept that, allow-list the
  CVEs or packages, or set "let through findings with no fixed version".
  Report mode shows what would be refused without refusing anything.
- The first review of an index takes from under a minute to about ten.
  Measured on jammy (amd64): `main` 1.5 min, `universe` (59,000 packages)
  1.7 min, `jammy-security/main` 8.5 min, most of it Grype matching
  kernel builds. A package requested before its index is reviewed gets
  `503` and succeeds on retry. A full Ubuntu mirror takes correspondingly
  longer after each database update. Verdicts are reused until the
  databases or the policy change, and reviews use a few hundred MB of
  server memory plus what the scanners need (allow 8 GB).
- Upgrading a server that already holds mirrors to this version starts
  enforcing: once the databases are in, every held package that is
  refused is purged. To look first, start it with `HF_VULN_GATE=off` and
  switch to report mode in the UI.
- The databases need about 6 GB under `HF_VULN_DIR` and outbound access to
  `mirror.gcr.io`/`ghcr.io` (Trivy) and `grype.anchore.io` (Grype); the
  scanners honour `HTTPS_PROXY`, `TRIVY_DB_REPOSITORY` and
  `GRYPE_DB_UPDATE_URL`. A server that cannot reach them keeps using the
  databases it has (copy them into `HF_VULN_DIR/trivy/cache` and
  `HF_VULN_DIR/grype/db` to seed it).
- Air-gapped instances gate what they import like everything else.
  Transfer bundles carry the scanner databases (about 5 GB, resent only
  when they changed; untick "Vulnerability scanner databases" to leave
  them out), the import installs them and triggers a re-check, and
  refused packages are purged there too. Without databases an air-gapped
  instance answers `503` for packages, so send them with the first bundle.
- Hosted APT repositories are checked at upload and re-checked with
  everything else; a package that becomes refused is withdrawn from the
  repository and its indexes are republished.

```bash
# report without refusing anything (the default is to enforce)
curl -X PUT localhost:8080/api/vulnerabilities/policy -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"enabled":true,"mode":"report"}'
# scanners, last re-check and per-remote counts
curl localhost:8080/api/vulnerabilities -H "Authorization: Bearer $TOKEN"
# what is refused in one remote, with findings and fixes
curl "localhost:8080/api/vulnerabilities/remotes/ubuntu/blocked?limit=50" -H "Authorization: Bearer $TOKEN"
```

Policy fields: `enabled`, `mode` (`enforce` or `report`), `severities`,
`scanners`, `ignoreUnfixed`, `failOpen`, `allowIds`, `allowPackages`
(`name`, `deb:name`, `pypi:name`), `exemptRemotes` (hosted repositories as
`hosted-<name>`), `ensureFixes`, `contentScan`, `maxContentBytes`,
`dbUpdateHours`. Refusals, purges and fetched fixes are written to the
audit log as `vuln.*` events.

## Custom certificate authorities

Outbound TLS (pull-through remotes, S3, the OIDC provider, webhooks) trusts
the system roots plus any PEM certificates found in the files or
directories listed in `HF_CA_CERTS` (comma or colon separated). The sources
are re-read when they change on disk, so rotating a mounted Secret takes
effect without a restart. Administrators can see what is trusted at
`GET /api/system/certificates` and in Settings → Storage.

```bash
# Docker: mount a directory of .crt/.pem files
docker run ... -v /srv/pki/ca:/etc/ladon/ca:ro -e HF_CA_CERTS=/etc/ladon/ca ladon
```

On Kubernetes the base Deployment already mounts the optional Secret
`ladon-ca` at `/etc/ladon/ca` and sets `HF_CA_CERTS`. Each key of
that Secret becomes one file. Fill it however you like; the recommended way
is External Secrets Operator: `k8s/addons/external-secrets/` contains an
`ExternalSecret` for the CA bundle(s) and one for the application secrets.

## Container image

The Dockerfile builds on Chainguard's Wolfi images and the runtime stage is
`cgr.dev/chainguard/glibc-dynamic`: no shell and no package manager, just
the statically linked server, the built UI, the Trivy and Grype binaries
from Wolfi's packages (glibc is there because Trivy links against it), CA
certificates and time zone data.
It runs as the unprivileged `nonroot` user (uid 65532), works with a
read-only root filesystem and all capabilities dropped, and the health check
is the binary probing itself (`ladon healthcheck`), so no extra tools
are needed. Base images are pinned by digest; bump them by updating the
digests at the top of the Dockerfile. CI runs the image hardened and scans
it with Trivy, failing on fixable HIGH or CRITICAL findings.

```bash
docker run --rm -p 8080:8080 --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges \
  -v ladon-data:/data -e JWT_SECRET=change-me ladon:latest
```

## Kubernetes

**Helm (recommended).** The chart in
[`charts/ladon`](charts/ladon/README.md) covers single
node, NFS/EFS multi-replica and S3 deployments, External Secrets, custom
CAs, Ingress, ServiceMonitor and NetworkPolicy, with every value documented.

```bash
helm install ladon ./charts/ladon -n ladon --create-namespace \
  --set config.publicUrl=https://ladon.example.com --set ingress.enabled=true \
  --set ingress.hosts[0].host=ladon.example.com
helm test ladon -n ladon
```

**Kustomize.** `k8s/base` holds plain manifests; `k8s/overlays/{dev,staging,prod}`
set namespace, image tag, public URL and sizing, and `k8s/all-in-one.yaml`
is the rendered base. See [k8s/README.md](k8s/README.md).

```bash
./k8s/deploy.sh dev             # kubectl apply -k k8s/overlays/dev
kubectl port-forward svc/ladon 8080:8080
```

Either way, set the public URL to the Ingress host so LFS upload links and
the OIDC redirect URI resolve, keep secrets out of git (the chart generates
them or defers to External Secrets), and pick a storage layout: one replica
on a ReadWriteOnce volume, several replicas on ReadWriteMany (NFS/EFS) with
`HF_STORAGE_BACKEND=nfs`, or blobs on S3.

## Development

```bash
make check         # gofmt, go vet, go test -race
make ui-test       # tsc + vitest
make ui            # production UI build into frontend/dist
make docker        # Wolfi-based container image
make helm-lint     # lint the chart and render every ci/ value set
```

[DEVELOPER.md](DEVELOPER.md) describes the packages and how requests flow.
[SECURITY.md](SECURITY.md) covers the threat model and hardening.
[CHANGELOG.md](CHANGELOG.md) lists notable changes.

## License

Ladon is source-available under the
[PolyForm Noncommercial License 1.0.0](LICENSE). You may use, modify and
share it for any noncommercial purpose: personal use, research, hobby
projects, and use by charities, educational institutions and public bodies.
**Commercial use is not permitted** under this licence; to use Ladon
commercially, open an issue on
[purser-io/ladon](https://github.com/purser-io/ladon) to ask about a
commercial licence.

Because of the noncommercial restriction, Ladon is not "open source" in the
OSI sense.
