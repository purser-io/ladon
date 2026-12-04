#!/usr/bin/env bash
# Deploy an overlay: ./k8s/deploy.sh [dev|staging|prod]
# Set BUILD=1 to build the image first; set K3D_CLUSTER to import it into k3d.
set -euo pipefail
cd "$(dirname "$0")/.."

ENV_NAME="${1:-dev}"
IMAGE="${IMAGE:-ladon}"
TAG="${TAG:-$ENV_NAME}"

if [[ ! -d "k8s/overlays/$ENV_NAME" ]]; then
  echo "unknown overlay '$ENV_NAME' (expected dev, staging or prod)" >&2
  exit 1
fi
command -v kubectl >/dev/null || { echo "kubectl is required" >&2; exit 1; }

if [[ "${BUILD:-0}" == "1" ]]; then
  docker build -t "$IMAGE:$TAG" .
  if [[ -n "${K3D_CLUSTER:-}" ]]; then
    k3d image import "$IMAGE:$TAG" -c "$K3D_CLUSTER"
  fi
fi

kubectl apply -k "k8s/overlays/$ENV_NAME"
kubectl rollout status deployment/ladon --timeout=300s \
  -n "$(kubectl kustomize "k8s/overlays/$ENV_NAME" | awk '/^  namespace:/{print $2; exit}')"
echo "Port-forward with: kubectl port-forward svc/ladon 8080:8080"
