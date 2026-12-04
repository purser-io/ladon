# Makefile for the HuggingFace compatible artifact server

.PHONY: run build test vet fmt lint check clean ui ui-dev ui-test e2e docker docker-run compose-up compose-down helm-lint helm-template helm-package

BINARY     ?= ladon
STORAGE_DIR ?= ./data
PORT       ?= 8080

run: ## Run the server from source
	HF_STORAGE_DIR=$(STORAGE_DIR) HF_PORT=$(PORT) go run ./cmd/ladon

build: ## Build the server binary
	go build -o $(BINARY) ./cmd/ladon

test: ## Run Go tests
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -w cmd internal pkg

lint: vet
	@test -z "$$(gofmt -l cmd internal pkg)" || (echo "gofmt needed:" && gofmt -l cmd internal pkg && exit 1)

check: lint test ## Lint and test everything

ui: ## Build the web UI into frontend/dist
	cd frontend && npm ci && npm run build

ui-dev: ## Run the Vite dev server on :3000
	cd frontend && npm run dev

ui-test: ## Typecheck and test the web UI
	cd frontend && npx tsc --noEmit && npx vitest run

e2e: ## Run the huggingface_hub end-to-end test against a running server
	HF_ENDPOINT=http://localhost:$(PORT) python3 scripts/e2e_huggingface.py

docker: ## Build the container image (server + UI)
	docker build -t ladon:latest .

docker-run: docker
	docker run --rm -p 8080:8080 -v ladon-data:/data \
		-e JWT_SECRET=$${JWT_SECRET:-dev-secret} -e HF_ADMIN_PASSWORD=$${HF_ADMIN_PASSWORD:-admin123} \
		ladon:latest

CHART := charts/ladon

helm-lint: ## Lint the Helm chart with every ci/ value set
	helm lint $(CHART)
	@for f in $(CHART)/ci/*.yaml; do helm lint $(CHART) -f $$f >/dev/null && echo "lint ok: $$f"; done

helm-template: ## Render the chart (default and ci/ values) and validate with kubeconform
	@for f in "" $(CHART)/ci/*.yaml; do \
		if [ -n "$$f" ]; then args="-f $$f"; else args=""; fi; \
		helm template ladon $(CHART) $$args | kubeconform -strict -ignore-missing-schemas -summary || exit 1; \
	done

helm-package: ## Package the chart into dist/
	mkdir -p dist && helm package $(CHART) -d dist

compose-up:
	docker compose up -d --build

compose-down:
	docker compose down

clean:
	go clean -testcache
	rm -f $(BINARY) coverage.out
	rm -rf frontend/dist
