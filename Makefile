SHELL := /bin/bash
GO_ENV ?=
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
VERSION_MAJOR := $(shell echo $(VERSION) | cut -f1 -d.)
VERSION_MINOR := $(shell echo $(VERSION) | cut -f2 -d.)
SHORT_SHA1 := $(shell git rev-parse --short HEAD)
DATE := $(shell date -u +'%Y-%m-%dT%H:%M:%Sz')
GOBUILD := CGO_ENABLED=0 go build -trimpath -buildmode=pie -ldflags "-s -w -X main.version=$(VERSION)"
STATICBUILD := CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)"
MODULES := api pqtls keyring slots/tpm slots/soft webhook kmsplugin cli nodeagent nodeagent/source e2e
IMAGES := kanebitsu-node kanebitsu-webhook
KANEBITSU_IMAGE_REPO ?= kanebitsu
KANEBITSU_IMAGE_TAG ?= latest
RELEASE := kanebitsu-kms_$(VERSION)_linux_amd64 kanebitsu_$(VERSION)_linux_amd64 kanebitsu-webhook_$(VERSION)_linux_amd64 kanebitsu-node_$(VERSION)_linux_amd64
BUILD_ARGS := --build-arg BUILD_GOOS=linux --build-arg BUILD_DATE=$(DATE) --build-arg BUILD_REF=$(SHORT_SHA1) --build-arg BUILD_VERSION=$(VERSION)
GOBIN_DIR := $(or $(shell go env GOBIN),$(shell go env GOPATH)/bin)
GOLANGCI_LINT ?= $(GOBIN_DIR)/golangci-lint
GOVULNCHECK ?= $(GOBIN_DIR)/govulncheck
GOSEC ?= $(GOBIN_DIR)/gosec

.PHONY: build test vet images release buildx update lint vulncheck gosec
build:
	mkdir -p bin
	$(GO_ENV) $(GOBUILD) -o bin/kanebitsu-kms ./kmsplugin/cmd/kanebitsu-kms
	$(GO_ENV) $(GOBUILD) -o bin/kanebitsu ./cli/cmd/kanebitsu
	$(GO_ENV) $(GOBUILD) -o bin/kanebitsu-webhook ./webhook/cmd/kanebitsu-webhook
	$(GO_ENV) $(GOBUILD) -o bin/kanebitsu-node ./nodeagent/cmd/kanebitsu-node

test:
	set -e; for m in $(MODULES); do $(GO_ENV) go -C $$m test -p 4 ./...; done

vet:
	set -e; for m in $(MODULES); do $(GO_ENV) go -C $$m vet ./...; done

images:
	docker build --platform linux/amd64 $(BUILD_ARGS) -f build/kanebitsu-node.Dockerfile -t $(KANEBITSU_IMAGE_REPO)/kanebitsu-node:$(KANEBITSU_IMAGE_TAG) .
	docker build --platform linux/amd64 $(BUILD_ARGS) -f build/kanebitsu-webhook.Dockerfile -t $(KANEBITSU_IMAGE_REPO)/kanebitsu-webhook:$(KANEBITSU_IMAGE_TAG) .

release:
	mkdir -p dist
	$(GO_ENV) $(STATICBUILD) -o dist/kanebitsu-kms_$(VERSION)_linux_amd64 ./kmsplugin/cmd/kanebitsu-kms
	$(GO_ENV) $(STATICBUILD) -o dist/kanebitsu_$(VERSION)_linux_amd64 ./cli/cmd/kanebitsu
	$(GO_ENV) $(STATICBUILD) -o dist/kanebitsu-webhook_$(VERSION)_linux_amd64 ./webhook/cmd/kanebitsu-webhook
	$(GO_ENV) $(STATICBUILD) -o dist/kanebitsu-node_$(VERSION)_linux_amd64 ./nodeagent/cmd/kanebitsu-node
	cd dist && sha256sum -- $(RELEASE) > SHA256SUMS

buildx:
	set -e; for img in $(IMAGES); do \
		docker buildx build --pull --push \
			--platform linux/amd64,linux/arm64 \
			$(BUILD_ARGS) \
			--file build/$$img.Dockerfile \
			--tag $(KANEBITSU_IMAGE_REPO)/$$img:$(VERSION) \
			. ; \
		if [[ "$(VERSION)" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$$ ]]; then \
			skopeo copy --all docker://$(KANEBITSU_IMAGE_REPO)/$$img:$(VERSION) docker://$(KANEBITSU_IMAGE_REPO)/$$img:$(VERSION_MAJOR); \
			skopeo copy --all docker://$(KANEBITSU_IMAGE_REPO)/$$img:$(VERSION) docker://$(KANEBITSU_IMAGE_REPO)/$$img:$(VERSION_MAJOR).$(VERSION_MINOR); \
			skopeo copy --all docker://$(KANEBITSU_IMAGE_REPO)/$$img:$(VERSION) docker://$(KANEBITSU_IMAGE_REPO)/$$img:latest; \
		fi; \
	done

update:
	set -e; for m in $(MODULES); do $(GO_ENV) GOPROXY=direct go -C $$m get -u -t ./...; $(GO_ENV) GOPROXY=direct go -C $$m mod tidy; done
	$(GO_ENV) GOWORK=off GOPROXY=direct go -C test/vm/swinit get -u -t ./...
	$(GO_ENV) GOWORK=off GOPROXY=direct go -C test/vm/swinit mod tidy
	$(GO_ENV) go work sync

lint:
	$(GOLANGCI_LINT) config verify
	rc=0; for m in $(MODULES); do $(GO_ENV) (cd $$m && $(GOLANGCI_LINT) run) || rc=1; done; \
	$(GO_ENV) (cd test/vm/swinit && GOWORK=off $(GOLANGCI_LINT) run) || rc=1; exit $$rc

vulncheck:
	rc=0; for m in $(MODULES); do $(GO_ENV) (cd $$m && $(GOVULNCHECK) ./...) || rc=1; done; \
	$(GO_ENV) (cd test/vm/swinit && GOWORK=off $(GOVULNCHECK) ./...) || rc=1; exit $$rc

gosec:
	rc=0; for m in $(MODULES); do $(GO_ENV) (cd $$m && $(GOSEC) ./...) || rc=1; done; \
	$(GO_ENV) (cd test/vm/swinit && GOWORK=off $(GOSEC) ./...) || rc=1; exit $$rc
