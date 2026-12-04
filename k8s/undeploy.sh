#!/usr/bin/env bash
# Remove an overlay: ./k8s/undeploy.sh [dev|staging|prod]
# The PersistentVolumeClaim is kept unless DELETE_DATA=1.
set -euo pipefail
cd "$(dirname "$0")/.."
ENV_NAME="${1:-dev}"
if [[ "${DELETE_DATA:-0}" == "1" ]]; then
  kubectl delete -k "k8s/overlays/$ENV_NAME" --ignore-not-found
else
  kubectl kustomize "k8s/overlays/$ENV_NAME" | kubectl delete --ignore-not-found -f - \
    --field-selector 'metadata.name!=ladon-pvc' 2>/dev/null \
    || kubectl delete -k "k8s/overlays/$ENV_NAME" --ignore-not-found
fi
