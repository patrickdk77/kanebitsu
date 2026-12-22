SHELL := /bin/bash
GO_ENV ?=
GOBUILD := CGO_ENABLED=0 go build -trimpath -buildmode=pie -ldflags "-s -w"
STATICBUILD := CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w"
MODULES := api pqtls keyring slots/tpm slots/soft webhook kmsplugin cli nodeagent nodeagent/source e2e
KANEBITSU_IMAGE_REPO ?= kanebitsu
KANEBITSU_IMAGE_TAG ?= latest
RELEASE := kanebitsu-kms_linux_amd64 kanebitsu_linux_amd64 kanebitsu-webhook_linux_amd64 kanebitsu-node_linux_amd64

.PHONY: build test vet images release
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
	docker build --platform linux/amd64 -f build/kanebitsu-node.Dockerfile -t $(KANEBITSU_IMAGE_REPO)/kanebitsu-node:$(KANEBITSU_IMAGE_TAG) .
	docker build --platform linux/amd64 -f build/kanebitsu-webhook.Dockerfile -t $(KANEBITSU_IMAGE_REPO)/kanebitsu-webhook:$(KANEBITSU_IMAGE_TAG) .

release:
	mkdir -p dist
	$(GO_ENV) $(STATICBUILD) -o dist/kanebitsu-kms_linux_amd64 ./kmsplugin/cmd/kanebitsu-kms
	$(GO_ENV) $(STATICBUILD) -o dist/kanebitsu_linux_amd64 ./cli/cmd/kanebitsu
	$(GO_ENV) $(STATICBUILD) -o dist/kanebitsu-webhook_linux_amd64 ./webhook/cmd/kanebitsu-webhook
	$(GO_ENV) $(STATICBUILD) -o dist/kanebitsu-node_linux_amd64 ./nodeagent/cmd/kanebitsu-node
	cd dist && sha256sum -- $(RELEASE) > SHA256SUMS
