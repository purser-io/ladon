# Kubernetes (kustomize)

Plain manifests for people who prefer `kubectl apply -k`. The Helm chart in
[`../charts/ladon`](../charts/ladon/README.md) is the
recommended path and exposes the same deployment as values. `base/` is
environment-neutral; `overlays/` adjust namespace, image tag, public URL
and sizing.

```
base/
  service-account.yaml, rbac.yaml   non-root ServiceAccount, empty Role
  secret.yaml                       PLACEHOLDER jwt-secret and admin-password
  configmap.yaml                    HF_* environment
  pvc.yaml                          100Gi ReadWriteOnce
  service.yaml, ingress.yaml        ClusterIP on 8080, nginx Ingress with TLS
  deployment.yaml                   one replica, read-only root fs, probes on /health
overlays/dev, staging, prod
all-in-one.yaml                     rendered base, for `kubectl apply -f`
```

## Deploy

```bash
# optional: build and import into k3d
BUILD=1 K3D_CLUSTER=default ./k8s/deploy.sh dev

./k8s/deploy.sh staging
./k8s/undeploy.sh staging           # keeps the PVC; DELETE_DATA=1 removes it
```

Before any shared environment:

1. Create `ladon-secrets` with real values and remove `secret.yaml`
   from the base, or use the prod overlay's `secretGenerator` with values
   injected at deploy time.
2. Set `HF_PUBLIC_URL` and the Ingress host in the overlay. LFS upload links
   are absolute URLs built from `HF_PUBLIC_URL`.
3. Size the PVC for your models; the blob store deduplicates identical
   files across repositories.

## Storage choices

- **PVC (default).** `HF_STORAGE_BACKEND=local`; everything on the
  `ladon-pvc` volume.
- **EFS / NFS.** Point `ladon-pvc` at an EFS or NFS storage class
  (ReadWriteMany is fine), set `HF_STORAGE_BACKEND=nfs` and
  `HF_STORAGE_REQUIRE_MOUNT=true` in the configmap so the pod refuses to
  start on an unmounted volume.
- **S3.** `HF_STORAGE_BACKEND=s3` with `HF_S3_BUCKET` (and `HF_S3_ENDPOINT`
  for MinIO/Ceph). Prefer an IAM role for the service account (IRSA) over
  static keys; keys go in `ladon-secrets` as `s3-access-key` and
  `s3-secret-key`. The PVC then holds only metadata and a bounded blob cache,
  so it can be small.

## Scaling out

The base ships one replica on a `ReadWriteOnce` claim. To run several:

1. Use a `ReadWriteMany` storage class for `ladon-pvc` (EFS, NFS,
   CephFS) and set `HF_STORAGE_BACKEND=nfs` with
   `HF_STORAGE_REQUIRE_MOUNT=true`, or keep metadata there and put blobs
   on S3.
2. Keep `JWT_SECRET` in the shared secret (it already is).
3. Raise `replicas`; the rolling update strategy is already in place.

Writers coordinate through lock files on the shared volume, and
`HF_GC_INTERVAL` collection is taken by whichever replica wins the lock.

## Regenerating all-in-one.yaml

```bash
kubectl kustomize k8s/base > k8s/all-in-one.yaml   # then restore the two header lines
```

CI fails if the file drifts from the base.

## Secrets via External Secrets Operator

`addons/external-secrets/` holds `ExternalSecret` resources for the
application secrets (`ladon-secrets`) and for custom CA certificates
(`ladon-ca`, mounted at `/etc/ladon/ca` and trusted for all
outbound TLS, reloaded live). Include the add-on from an overlay and delete
the placeholder `Secret` from the base as shown in its `kustomization.yaml`.
Point `secretStoreRef` at your (Cluster)SecretStore and adjust the remote
keys.

## Migrating a deployment made before the rename

Deployments created before the project was renamed use different object
names. `migrate-names.sh` moves them to the `ladon*` names **without copying
or touching data**: it copies the Secrets, scales the old Deployment to zero,
sets the volume's reclaim policy to Retain, deletes the old claim, binds the
same PersistentVolume to a new `ladon-pvc` claim, and removes the old
objects. It only prints what it would do unless `APPLY=1` is set.

```bash
kubectl -n production get deploy,svc,ingress,configmap,secret,pvc   # find the old names
NAMESPACE=production OLD_APP=<old deployment> OLD_PREFIX=<old prefix> ./k8s/migrate-names.sh
APPLY=1 NAMESPACE=production OLD_APP=<old deployment> OLD_PREFIX=<old prefix> ./k8s/migrate-names.sh
./k8s/deploy.sh prod
```

`OLD_PREFIX` is the part before `-config`, `-secrets`, `-ca` and `-pvc`.
Remove the placeholder Secret from your overlay before deploying (see the
External Secrets section), or it overwrites the copied `ladon-secrets`.
Expect a short outage while the pod is stopped. Prometheus series are now
prefixed `ladon_`; update dashboards and alerts.
