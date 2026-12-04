# ladon Helm chart

Deploys [Ladon](../../README.md): a self-hosted artifact server
with a HuggingFace Hub compatible API, hosted and cached APT repositories,
pull-through model caches, OpenID Connect single sign-on and air-gapped
export/import. One container serves the API and the React web UI.

- Chart version: see `Chart.yaml` (`version`); application version: `appVersion`
- Kubernetes ≥ 1.25
- Image: `cgr.dev/chainguard/glibc-dynamic` based, runs as uid 65532 with a
  read-only root filesystem; the chart's security contexts match it.
- The image carries Trivy and Grype for the vulnerability gate, which is on
  by default (Settings > Vulnerabilities; `config.extraEnv.HF_VULN_GATE: "off"`
  starts a new release with it off). Their databases live on the data
  volume under `vuln/` and need about 6 GB plus outbound HTTPS to
  `mirror.gcr.io`/`ghcr.io` and `grype.anchore.io`; set proxies or a
  database mirror through `config.extraEnv` (`HTTPS_PROXY`,
  `TRIVY_DB_REPOSITORY`, `GRYPE_DB_UPDATE_URL`). Reviews of large
  distribution indexes use several GB of memory for a minute or two:
  allow at least 8Gi if you mirror Ubuntu or Debian with the gate on.

## Quick start

```bash
helm install ladon ./charts/ladon \
  --namespace ladon --create-namespace \
  --set config.publicUrl=https://ladon.example.com \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host=ladon.example.com \
  --set ingress.tls[0].secretName=ladon-tls \
  --set ingress.tls[0].hosts[0]=ladon.example.com
```

The release notes print how to port-forward, fetch the generated admin
password and point `HF_ENDPOINT` at the server. With no `--set` at all
the chart still installs: one replica, a 100 Gi `ReadWriteOnce` claim,
blobs on that volume, a random JWT secret and admin password kept in the
Secret `<release>-ladon`.

```bash
helm test ladon -n ladon      # curls /health from inside the cluster
helm upgrade ladon ./charts/ladon -n ladon -f my-values.yaml
helm uninstall ladon -n ladon # keeps the PersistentVolumeClaim
```

Generated secrets survive upgrades: the chart reads the existing Secret
before rendering and reuses its values.

## Deployment scenarios

### Single node, persistent volume (default)

`storage.backend=local`. Everything lives on the claim. Keep
`replicaCount: 1`; with a `ReadWriteOnce` volume set
`strategy.type=Recreate` so an upgrade does not try to run two pods.

### Several replicas on NFS/EFS

```yaml
replicaCount: 3
storage:
  backend: nfs          # refuses to start on an unmounted volume
persistence:
  storageClass: efs
  accessModes: [ReadWriteMany]
  size: 1Ti
podDisruptionBudget:
  enabled: true
```

Replicas coordinate with lock files on the shared volume and share the
JWT secret from the chart's Secret, so sessions work across pods.

### Blobs on S3, metadata on a small volume

```yaml
replicaCount: 2
storage:
  backend: s3
  s3:
    bucket: ladon
    region: eu-central-1
    # endpoint: minio.minio.svc:9000   # MinIO / Ceph RGW
    # useSSL: false
    # pathStyle: true
persistence:
  size: 20Gi
  accessModes: [ReadWriteMany]   # metadata is still shared between replicas
serviceAccount:
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/ladon
```

With an IAM role (IRSA) no keys are needed. Static keys go in
`secrets.s3AccessKey` / `secrets.s3SecretKey` or in the existing Secret as
`s3-access-key` / `s3-secret-key`. Each pod keeps a bounded read cache on an
emptyDir (`storage.s3.cache`).

### Secrets from External Secrets Operator

```yaml
secrets:
  create: false
externalSecrets:
  enabled: true
  secretStoreRef: { kind: ClusterSecretStore, name: vault }
  app:
    data:
      - secretKey: jwt-secret
        remoteRef: { key: ladon/app, property: jwt-secret }
      - secretKey: admin-password
        remoteRef: { key: ladon/app, property: admin-password }
  ca:
    enabled: true
    data:
      - secretKey: corporate-root.crt
        remoteRef: { key: pki/corporate-root, property: certificate }
```

The operator writes the application Secret and the CA Secret; the chart
only references them. Requires the ESO CRDs in the cluster.

### Custom certificate authorities

Outbound TLS (remotes, S3, the OIDC provider, webhooks) trusts the system
roots plus every PEM file in the Secret mounted at `/etc/ladon/ca`.
Three ways to fill it:

1. Inline: `caCertificates.certificates` (map of file name to PEM).
2. External Secrets: `externalSecrets.ca` as above.
3. Any other tool creating the Secret named `<release>-ladon-ca`
   (or `caCertificates.existingSecret`).

Changes are picked up without a restart. Administrators see what is
trusted under Settings → Storage.

### Behind an Ingress

`config.publicUrl` must be the URL clients use: large-file (LFS) upload
links and the single sign-on redirect URI are built from it. The default
nginx annotations remove the request size cap and lengthen timeouts for
multi-gigabyte files; adapt them for other controllers.

### Monitoring

Pods carry `prometheus.io/*` annotations by default
(`metrics.podAnnotations`). With the Prometheus Operator, set
`metrics.serviceMonitor.enabled=true`.

### Features configured at runtime

Remotes (HuggingFace and APT pull-through caches with sync schedules),
hosted APT repositories, branding, single sign-on (Keycloak, Authentik,
generic OIDC), per-repository group access, garbage collection runs and
air-gapped export/import are configured by an administrator in the web UI
or the admin API and stored on the data volume, not in Helm values.

## Values

| Key | Default | Description |
|---|---|---|
| `replicaCount` | `1` | Pods. More than one needs an RWX volume with `storage.backend=nfs` or blobs on S3. |
| `image.repository` | `ladon` | Image repository. |
| `image.tag` | `""` | Image tag; empty uses `Chart.appVersion`. |
| `image.digest` | `""` | Pin by digest (`sha256:…`); overrides the tag. |
| `image.pullPolicy` | `IfNotPresent` | |
| `imagePullSecrets` | `[]` | |
| `nameOverride`, `fullnameOverride` | `""` | Resource naming. |
| `config.publicUrl` | `""` | External base URL. Required for LFS uploads and OIDC. |
| `config.allowAnonymousRead` | `true` | Anonymous read access to public repositories. |
| `config.corsAllowOrigin` | `"*"` | Allowed CORS origin. |
| `config.jwtExpiry` | `24h` | Session token lifetime. |
| `config.lfsThreshold` | `1048576` | Bytes above which files use git-lfs. |
| `config.adminUser` | `admin` | Bootstrap administrator name. |
| `config.gc.interval` | `24h` | Blob garbage collection interval; empty = manual only. |
| `config.gc.grace` | `24h` | Minimum blob age before deletion. |
| `config.exportSplitBytes` | `4294967296` | Default export bundle part size. |
| `config.syncTick` | `1m` | Scheduler tick for remote syncs; `"0"` disables. |
| `config.extraEnv` | `{}` | Extra plain environment variables. |
| `config.extraEnvFrom` | `[]` | Extra env entries with `valueFrom`. |
| `storage.backend` | `local` | `local`, `nfs` or `s3`. |
| `storage.requireMount` | `null` | Force the mount-point check; defaults to true for `nfs`. |
| `storage.s3.bucket` | `""` | Required with `s3`. |
| `storage.s3.region` | `us-east-1` | |
| `storage.s3.endpoint` | `""` | Non-AWS endpoint, host[:port]. |
| `storage.s3.prefix` | `""` | Key prefix. |
| `storage.s3.useSSL` | `true` | |
| `storage.s3.pathStyle` | `false` | Path-style addressing (MinIO/Ceph). |
| `storage.s3.cache.enabled` | `true` | Per-pod read cache on an emptyDir. |
| `storage.s3.cache.maxBytes` | `10737418240` | Cache cap enforced by the server. |
| `storage.s3.cache.sizeLimit` | `20Gi` | emptyDir size limit. |
| `storage.s3.cache.cacheReads` | `true` | Also cache downloads, not only uploads. |
| `persistence.enabled` | `true` | Create/use a PVC (false = emptyDir, data lost on restart). |
| `persistence.existingClaim` | `""` | Use an existing claim. |
| `persistence.storageClass` | `""` | |
| `persistence.accessModes` | `[ReadWriteOnce]` | |
| `persistence.size` | `100Gi` | |
| `persistence.annotations` | `{}` | |
| `secrets.create` | `true` | Render the application Secret. |
| `secrets.existingSecret` | `""` | Existing Secret with `jwt-secret`, `admin-password`, optional S3 keys. |
| `secrets.jwtSecret` | `""` | Empty = generated once and kept. |
| `secrets.adminPassword` | `""` | Empty = generated once and kept. |
| `secrets.s3AccessKey`, `secrets.s3SecretKey` | `""` | Static S3 credentials. |
| `caCertificates.enabled` | `true` | Mount the CA Secret and set `HF_CA_CERTS`. |
| `caCertificates.existingSecret` | `""` | Secret to mount; default `<fullname>-ca`. |
| `caCertificates.certificates` | `{}` | Inline PEMs rendered into the CA Secret. |
| `externalSecrets.enabled` | `false` | Create ExternalSecret resources. |
| `externalSecrets.apiVersion` | `external-secrets.io/v1` | |
| `externalSecrets.refreshInterval` | `1h` | |
| `externalSecrets.secretStoreRef.kind` | `ClusterSecretStore` | |
| `externalSecrets.secretStoreRef.name` | `""` | Required when enabled. |
| `externalSecrets.app.enabled` | `true` | Populate the application Secret. |
| `externalSecrets.app.data` | jwt + admin | `spec.data` entries. |
| `externalSecrets.ca.enabled` | `false` | Populate the CA Secret. |
| `externalSecrets.ca.data` | `[]` | One entry per PEM file. |
| `serviceAccount.create` | `true` | |
| `serviceAccount.name` | `""` | |
| `serviceAccount.annotations` | `{}` | e.g. IRSA role ARN. |
| `serviceAccount.automountServiceAccountToken` | `false` | |
| `rbac.create` | `true` | Empty Role + RoleBinding. |
| `service.type` | `ClusterIP` | |
| `service.port` | `8080` | |
| `service.annotations` | `{}` | |
| `service.nodePort` | `null` | |
| `service.loadBalancerIP` | `""` | |
| `ingress.enabled` | `false` | |
| `ingress.className` | `nginx` | |
| `ingress.annotations` | nginx large-upload settings | |
| `ingress.hosts` | `ladon.example.com` | |
| `ingress.tls` | `[]` | |
| `resources` | 100m/256Mi – 2/2Gi | |
| `metrics.enabled` | `true` | |
| `metrics.podAnnotations` | `true` | `prometheus.io/*` pod annotations. |
| `metrics.serviceMonitor.enabled` | `false` | Prometheus Operator ServiceMonitor. |
| `metrics.serviceMonitor.interval` | `30s` | |
| `metrics.serviceMonitor.scrapeTimeout` | `10s` | |
| `metrics.serviceMonitor.labels` | `{}` | |
| `metrics.serviceMonitor.namespace` | `""` | Defaults to the release namespace. |
| `networkPolicy.enabled` | `false` | Ingress-only policy on port 8080. |
| `networkPolicy.ingressFrom` | `[]` | Allowed sources; empty = any. |
| `podDisruptionBudget.enabled` | `false` | Rendered only with `replicaCount > 1`. |
| `podDisruptionBudget.minAvailable` | `1` | |
| `strategy` | RollingUpdate, surge 1 | Use `Recreate` with one replica on RWO storage. |
| `probes.startup.periodSeconds` | `5` | |
| `probes.startup.failureThreshold` | `24` | |
| `probes.readiness.periodSeconds` | `10` | |
| `probes.liveness.periodSeconds` | `30` | |
| `podSecurityContext` | nonroot 65532, seccomp RuntimeDefault | |
| `securityContext` | read-only root fs, no capabilities | |
| `tmpVolume.sizeLimit` | `10Gi` | Scratch space for in-flight uploads. |
| `terminationGracePeriodSeconds` | `60` | |
| `priorityClassName` | `""` | |
| `podAnnotations`, `podLabels` | `{}` | |
| `nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints` | empty | |
| `extraVolumes`, `extraVolumeMounts` | `[]` | |

## Environment variables rendered

The ConfigMap carries the `HF_*` variables documented in the
[server README](../../README.md#configuration). `JWT_SECRET`,
`HF_ADMIN_PASSWORD` and the S3 keys come from the Secret. Anything the
chart does not expose can be added with `config.extraEnv`.

## Upgrading

### From a deployment made before the rename

No data has to move. Install this chart next to the old objects and point
it at the existing claim and Secret, then delete the old Deployment:

```bash
helm install ladon ./charts/ladon -n production \
  --set persistence.existingClaim=<old claim> \
  --set secrets.create=false --set secrets.existingSecret=<old secret> \
  --set caCertificates.existingSecret=<old CA secret>
```

With a ReadWriteOnce claim, scale the old Deployment to zero first so the
new pod can mount the volume. Prometheus series are now prefixed `ladon_`.

### Between chart versions

- Pods restart automatically when the ConfigMap changes (checksum
  annotation). Secret changes require a rollout: `kubectl rollout restart`.
- The data directory format is forward compatible; back up the claim (or
  use the built-in export) before major version upgrades.
- Changing `persistence.size` on an existing claim depends on the storage
  class supporting volume expansion.

## Development

```bash
helm lint charts/ladon
helm template x charts/ladon -f charts/ladon/ci/nfs-values.yaml | kubeconform -strict -ignore-missing-schemas
make helm-lint helm-template
```

The `ci/` directory holds value files exercised by CI (S3, NFS with
External Secrets, inline CA).
