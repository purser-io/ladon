# Developer guide

## Layout

```
cmd/ladon/        main: config, server, graceful shutdown, `healthcheck` subcommand
internal/config/        environment -> Config, with warnings for insecure defaults
internal/server/        wires everything into one http.Handler (used by tests too)
internal/storage/       Storage interface
internal/storage/cas/   SHA-256 content-addressable blob store on disk (local/NFS)
internal/storage/s3/    S3 blob store (minio-go) with a bounded local cache
internal/repo/          repository model: metadata, tree, commits, path safety
internal/remote/        pull-through remotes: config store, metadata/file caching
internal/remotesync/    "sync now" and scheduled refresh of remote caches
internal/apt/           .deb parsing, hosted APT repos (signed indexes), APT proxy
internal/gc/            blob garbage collection with lock-file coordination
internal/transfer/      air-gapped export/import: bundles, sinks (local/S3), deltas
internal/certs/         outbound TLS trust store: system roots + HF_CA_CERTS, live reload
internal/pypi/          PyPI pull-through proxy (PEP 503/691 parsing, rewritten links, file cache)
internal/files/         external file mirror: URL -> blob, served at /files/<collection>/<path>
internal/deps/          model dependencies: validation, cache status, fetch jobs, presets
internal/mirror/        server-side import of complete repositories through a remote
internal/jobs/          in-memory background job registry used by deps and mirror
internal/lockfile/      flock-based locks shared by replicas on one volume
internal/security/      users, groups, API tokens, JWT sessions, middleware, grants
internal/security/oidc/ OpenID Connect: config store, discovery, PKCE, JWKS verification
internal/audit/         append-only JSON audit log
internal/metrics/       Prometheus collectors and HTTP middleware
internal/api/           shared JSON helpers and error mapping
internal/api/huggingface/  Hub compatible routes (auth.go, repos.go, files.go)
internal/api/v1/        admin API: users, groups, repositories, remotes, storage, branding, …
internal/api/aptapi/    APT client routes (/apt/<name>/...) and admin routes
internal/api/oidcapi/   SSO login/callback flow and admin configuration
internal/api/transferapi/  export/import destinations, jobs, bundles
internal/api/depsapi/   dependencies, file mirror, PyPI proxy routes, imports, jobs
pkg/version/            version string (set at build time with -ldflags -X)
frontend/               React + Vite + Tailwind UI
charts/ladon/  Helm chart (documented values, ci/ value sets)
k8s/                    kustomize base, overlays and the External Secrets add-on
scripts/e2e_huggingface.py  end-to-end check with the real client
```

## Request flow

1. `cors` (in `internal/server`) answers preflight and sets headers.
2. gorilla/mux matches a route. `metrics.Middleware` records the route
   template and status; `security.Middleware` resolves a bearer token
   (JWT session or `hf_` API token) into a `*security.User` on the context.
   An invalid token is rejected with 401 right there. No token means
   anonymous.
3. Handlers wrap themselves in `sec.Require(scope, ...)`, `RequireUser` or
   `RequireAdmin`. Reads of private repositories check the user in the
   handler via `Layer.canRead`.
4. Handlers call `repo.Service`, which validates names and paths, takes a
   per-repository lock for writes, stores bytes through the CAS and links
   them into the working tree, then recomputes the commit sha from
   `index.json`.

## Repository model

A repository is a directory with `config.json` (metadata), `index.json`
(path to sha256/size/mtime) and `main/` (the working tree). The commit id is
`sha1` over the sorted index, so identical trees have identical ids and the
id changes on every content change. `ResolveRevision` accepts `main` or the
current sha only; there is no history.

Writes go through `Service.Apply`, which takes a list of operations
(`put`, `deleteFile`, `deleteFolder`) and applies them under the lock. Blobs
are hard-linked from the CAS when possible and copied otherwise. The index
is reconciled with the files on disk after every write and lazily on read,
which also upgrades repositories written by older versions that had no
index.

## LFS flow

`huggingface_hub` decides per file between a base64 "regular" upload inside
the commit payload and the git-lfs flow, based on the `preupload` response.
For LFS it posts to `/{ns}/{name}.git/info/lfs/objects/batch`, then PUTs the
bytes to the returned `upload.href` **without** an Authorization header.
The server therefore embeds a short-lived HMAC grant bound to the object id
in that link (`security.Manager.SignGrant`). The commit then references the
object by sha256 and the server links it into the tree.

## Testing

```bash
go test -race ./...            # unit tests + httptest end-to-end in internal/server
cd frontend && npx vitest run  # UI unit tests
make e2e                       # real huggingface_hub against a running server
```

`internal/server/server_test.go` drives the full stack over HTTP: login,
repository lifecycle, preupload/LFS/commit, resolve headers, Range requests,
tree listing, private repositories, users, groups, settings, tokens and
CORS. Add a case there whenever a handler changes behaviour.

## Adding a route

- HuggingFace compatible: add to `Layer.RegisterAPIRoutes` (or
  `RegisterRootRoutes` for paths the client expects without `/api`). Keep
  the response field names identical to huggingface.co; the client is strict
  about some of them (`siblings[].lfs.sha256`, `commitOid`, `url` on 409,
  `visibility` on settings).
- Admin: add to `v1.Handlers.RegisterRoutes`; it is mounted under both
  `/api` and `/v1`.

## Frontend notes

- `src/services/api.ts` owns the backend URL and auth helpers. The session
  token is `auth_token` in localStorage; always use `authHeaders()`.
- An empty `VITE_API_BASE_URL` at build time makes the UI call its own
  origin, which is how the container image serves it. Unset means
  `http://localhost:8080` for local development.
- Pages fetch in `useEffect`; never call a loader in the render body.
