#!/usr/bin/env bash
# Moves an existing kustomize deployment to the ladon resource names without
# touching its data: copies the Secrets, rebinds the existing PersistentVolume
# to a claim named ladon-pvc, and removes the old workload objects.
#
#   NAMESPACE=production OLD_APP=<old deployment name> OLD_PREFIX=<old prefix> \
#     ./k8s/migrate-names.sh            # dry run: prints every command
#   APPLY=1 NAMESPACE=... OLD_APP=... OLD_PREFIX=... ./k8s/migrate-names.sh
#
# OLD_APP is the name the old Deployment, Service and Ingress used.
# OLD_PREFIX is the prefix of the old ConfigMap, Secrets and claim, i.e. the
# part before -config, -secrets, -ca and -pvc. Find both with:
#   kubectl -n <ns> get deploy,svc,ingress,configmap,secret,pvc,sa,role
#
# Afterwards deploy the new manifests (./k8s/deploy.sh <env>). Remove the
# placeholder Secret from your overlay first (see addons/external-secrets),
# otherwise it overwrites the copied ladon-secrets.
# Requires kubectl and jq. Helm users do not need this script: install the
# chart with persistence.existingClaim and secrets.existingSecret instead.
set -euo pipefail

: "${NAMESPACE:?set NAMESPACE}"
: "${OLD_APP:?set OLD_APP (old Deployment name)}"
: "${OLD_PREFIX:?set OLD_PREFIX (old ConfigMap/Secret/PVC prefix)}"
NEW=ladon
APPLY="${APPLY:-0}"
k() { kubectl -n "$NAMESPACE" "$@"; }
run() {
  if [[ "$APPLY" == "1" ]]; then echo "+ $*"; "$@"; else echo "would run: $*"; fi
}
command -v kubectl >/dev/null || { echo "kubectl is required" >&2; exit 1; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 1; }

OLD_PVC="$OLD_PREFIX-pvc"
k get pvc "$OLD_PVC" >/dev/null || { echo "claim $OLD_PVC not found in $NAMESPACE" >&2; exit 1; }
k get pvc "$NEW-pvc" >/dev/null 2>&1 && { echo "claim $NEW-pvc already exists; nothing to migrate" >&2; exit 1; }
PV=$(k get pvc "$OLD_PVC" -o jsonpath='{.spec.volumeName}')
[[ -n "$PV" ]] || { echo "claim $OLD_PVC is not bound to a volume" >&2; exit 1; }
CLASS=$(k get pvc "$OLD_PVC" -o jsonpath='{.spec.storageClassName}')
SIZE=$(k get pvc "$OLD_PVC" -o jsonpath='{.spec.resources.requests.storage}')
MODES=$(k get pvc "$OLD_PVC" -o json | jq -c '.spec.accessModes')
echo "volume $PV ($SIZE, class ${CLASS:-<none>}, modes $MODES) moves from $OLD_PVC to $NEW-pvc"

# 1. Copy Secrets under the new names (values unchanged).
for kind in secrets ca; do
  if k get secret "$OLD_PREFIX-$kind" >/dev/null 2>&1; then
    if [[ "$APPLY" == "1" ]]; then
      k get secret "$OLD_PREFIX-$kind" -o json \
        | jq --arg n "$NEW-$kind" '{apiVersion, kind, type, data, metadata: {name: $n}}' \
        | k apply -f -
    else
      echo "would copy secret $OLD_PREFIX-$kind to $NEW-$kind"
    fi
  fi
done

# 2. Stop the old workload so nothing writes during the move.
run kubectl -n "$NAMESPACE" scale deployment "$OLD_APP" --replicas=0
run kubectl -n "$NAMESPACE" wait --for=delete pod -l "app=$OLD_APP" --timeout=180s

# 3. Keep the volume when its claim goes away, then hand it to the new claim.
run kubectl patch pv "$PV" -p '{"spec":{"persistentVolumeReclaimPolicy":"Retain"}}'
run kubectl -n "$NAMESPACE" delete pvc "$OLD_PVC" --wait=true
run kubectl patch pv "$PV" --type=json -p '[{"op":"remove","path":"/spec/claimRef"}]'
CLAIM=$(jq -n --arg n "$NEW-pvc" --arg ns "$NAMESPACE" --arg pv "$PV" --arg size "$SIZE" --arg class "$CLASS" --argjson modes "$MODES" \
  '{apiVersion:"v1",kind:"PersistentVolumeClaim",metadata:{name:$n,namespace:$ns},spec:({accessModes:$modes,resources:{requests:{storage:$size}},volumeName:$pv} + (if $class == "" then {} else {storageClassName:$class} end))}')
if [[ "$APPLY" == "1" ]]; then echo "+ create claim $NEW-pvc bound to $PV"; echo "$CLAIM" | kubectl apply -f -; else echo "would create: $CLAIM"; fi

# 4. Remove the old objects; the new manifests recreate them under new names.
for obj in "deployment/$OLD_APP" "service/$OLD_APP" "ingress/$OLD_APP" "configmap/$OLD_PREFIX-config" \
           "serviceaccount/$OLD_APP-sa" "role/$OLD_APP-role" "rolebinding/$OLD_APP-rolebinding" \
           "secret/$OLD_PREFIX-secrets" "secret/$OLD_PREFIX-ca"; do
  if k get "$obj" >/dev/null 2>&1; then run kubectl -n "$NAMESPACE" delete "$obj"; fi
done

if [[ "$APPLY" == "1" ]]; then
  echo "done: deploy the new manifests, e.g. ./k8s/deploy.sh <env>"
else
  echo "dry run only; rerun with APPLY=1 to make these changes"
fi
