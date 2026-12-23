# Packaging

kanebitsu-node and kanebitsu-webhook run in Kubernetes and get container images. All four binaries also build as static downloads. That is how kanebitsu-kms gets onto the control-plane nodes and the kanebitsu CLI onto admin machines. A release publishes both images and all four downloads for linux/amd64 and linux/arm64.

## Container images

| Image | Dockerfile | Entrypoint | User |
|---|---|---|---|
| kanebitsu-node | `build/kanebitsu-node.Dockerfile` | `/usr/local/bin/kanebitsu-node` | 0:0 |
| kanebitsu-webhook | `build/kanebitsu-webhook.Dockerfile` | `/usr/local/bin/kanebitsu-webhook` | 65532:65532 |

### Published images

Each release pushes both images to the GitHub Container Registry under the repository's own path, lowercased:

```
ghcr.io/<owner>/<repo>/kanebitsu-node
ghcr.io/<owner>/<repo>/kanebitsu-webhook
```

Each tag points at one image index for linux/amd64 and linux/arm64. The release tag v1.4.2 gets the image tags `v1.4.2`, `v1.4`, `v1` and `latest`. A prerelease tag such as v1.5.0-rc.1 gets only `v1.5.0-rc.1`, so `v1.5`, `v1` and `latest` stay on the last full release. "CI and releases" below covers a second registry.

### Building images yourself

Build both from the repository root:

```
export KANEBITSU_IMAGE_REPO=registry.example/kanebitsu
export KANEBITSU_IMAGE_TAG=latest
make images
```

`make images` runs `docker build --platform linux/amd64` once per Dockerfile, with the repository root as the context. It tags the images `$KANEBITSU_IMAGE_REPO/kanebitsu-node:$KANEBITSU_IMAGE_TAG` and `$KANEBITSU_IMAGE_REPO/kanebitsu-webhook:$KANEBITSU_IMAGE_TAG`. Without the variables the tags are `kanebitsu/<name>:latest`. It does not push. `make -n images` prints the two commands without running them. These local images are amd64 only.

`make buildx` builds both images for linux/amd64 and linux/arm64 with `docker buildx build --pull --push` and pushes them as `$KANEBITSU_IMAGE_REPO/<name>:$VERSION`. When VERSION is a plain release such as v1.4.2, skopeo then copies each image to `v1`, `v1.4` and `latest`. A prerelease or a `git describe` version such as `v1.4.2-3-g1a2b3c4-dirty` gets only its own tag. VERSION comes from `git describe`, so run it on a release tag or pass `VERSION=v1.4.2`. The buildx builder needs a native arm64 node.

All three paths, the release workflow, `make images` and `make buildx`, pass the version, the commit and the build date to the Dockerfiles as build arguments.

Each Dockerfile builds in `golang:1.27-trixie` with the same command as `make build`, `CGO_ENABLED=0 go build -trimpath -buildmode=pie -ldflags "-s -w -X main.version=..."`, and copies the binary into `gcr.io/distroless/base-debian13`. The version comes from the `BUILD_VERSION` build argument, and a build without it reports `dev`. The final stage carries OCI and label-schema labels with the version, the commit, the build date, the source URL and the MIT license.

The builds turn cgo off. With cgo every OS thread gets an 8 MiB glibc stack, and the `mlockall` in kanebitsu-node and kanebitsu-kms keeps all of it resident. A pie binary without cgo links no library, but it still has an ELF interpreter, such as `/lib64/ld-linux-x86-64.so.2` on amd64, so the runtime image needs the glibc loader. The distroless base image has it, plus CA certificates and tzdata, and no shell. An Alpine runtime has no glibc loader, and these binaries do not start there.

The build context is the whole workspace. go.work lists every module, and `go build` stops with an error when any of them is missing, even for a binary that does not import it. `.dockerignore` leaves out `.git`, `.github`, `.work`, `bin`, `build`, `deploy`, `dist`, `docs`, `test`, top-level Markdown files, test files and `testdata`.

### kanebitsu-node

The node agent runs as root. The image sets only the user. The DaemonSet adds `privileged: true`, which the agent needs for its mounts and for fanotify permission events. It listens for peers on 8443.

### kanebitsu-webhook

The webhook runs as UID and GID 65532, the distroless nonroot user. It reads `/etc/kanebitsu/webhook.yaml` unless you pass `-config`. The default listen address is `:8443`, which needs no root.

The image has no writable state directory. Mount a persistent volume at `/var/lib/kanebitsu-webhook` that UID 65532 can write, for example with `fsGroup: 65532`. The default `keyDir` and `generationFile` live there. Without a volume the webhook exits at start, because it cannot create the key directory. Do not use an emptyDir. When the pod is replaced, the webhook generates new keys, and a tang slot bound to the old keys can no longer unlock.

The image has no shell, so a `notify` command must name a binary inside the container. Build your own image on top of this one with the script and its interpreter, or mount a static binary and point `notify` at it.

The webhook manifests are in `deploy/webhook/`. See [webhook-deploy.md](webhook-deploy.md).

## Image names in the manifests

`KANEBITSU_IMAGE_REPO` and `KANEBITSU_IMAGE_TAG` set the image names. `make images` tags with them, and the manifests in `deploy/nodeagent/` and `deploy/webhook/` use `${KANEBITSU_IMAGE_REPO}/<name>:${KANEBITSU_IMAGE_TAG}`. Add both to the envsubst list when you apply them:

```
export KANEBITSU_IMAGE_REPO=registry.example/kanebitsu
export KANEBITSU_IMAGE_TAG=latest
envsubst '$KANEBITSU_IMAGE_REPO $KANEBITSU_IMAGE_TAG $GCP_WORKLOAD_IDENTITY_AUDIENCE $AZURE_TENANT_ID' \
  < deploy/nodeagent/daemonset.yaml | kubectl apply -f -
```

envsubst turns an unset variable into an empty string, which leaves a broken image name such as `/kanebitsu-node:`, so export both first. docs/nodeagent.md has the other steps. The deploy bundle of a release already has both filled in, see "The deploy bundle" below.

Pin `KANEBITSU_IMAGE_TAG` to a release tag in production. With `latest` and no `imagePullPolicy`, Kubernetes uses `Always`, so kubelet pulls the image every time a pod starts.

## Release assets

Every GitHub release carries these files. `<tag>` is the release tag, such as v1.4.2, and `<arch>` is amd64 or arm64.

| File | What it is | Install as |
|---|---|---|
| `kanebitsu-kms_<tag>_linux_<arch>` | KMS v2 plugin | `/usr/local/bin/kanebitsu-kms`, see docs/kmsplugin.md |
| `kanebitsu_<tag>_linux_<arch>` | admin CLI | `kanebitsu` |
| `kanebitsu-webhook_<tag>_linux_<arch>` | webhook, for hosts outside Kubernetes | `kanebitsu-webhook` |
| `kanebitsu-node_<tag>_linux_<arch>` | node agent | `kanebitsu-node` |
| `kanebitsu-deploy_<tag>.tar.gz` | `deploy/` with the release's image names filled in | see below |
| `SHA256SUMS` | SHA-256 of every other file | |

The release builds the binaries with `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=<tag>"`. Unlike `make build` and the images, they are not pie. They are fully static with no ELF interpreter, so they run on glibc and musl systems alike. `file` reports them as statically linked.

Check a download and install the plugin:

```
sha256sum -c --ignore-missing SHA256SUMS
install -m 0755 kanebitsu-kms_v1.4.2_linux_amd64 /usr/local/bin/kanebitsu-kms
```

### The deploy bundle

`kanebitsu-deploy_<tag>.tar.gz` holds `deploy/` from the tagged commit. The release runs every file through envsubst with the list `$KANEBITSU_IMAGE_REPO $KANEBITSU_IMAGE_TAG`, set to `ghcr.io/<owner>/<repo>` and the tag, so the manifests name the release's own images. Every other placeholder, such as `${GCP_WORKLOAD_IDENTITY_AUDIENCE}` and `${AZURE_TENANT_ID}`, stays as written. Apply the node agent with the two that are left:

```
tar -xzf kanebitsu-deploy_v1.4.2.tar.gz
envsubst '$GCP_WORKLOAD_IDENTITY_AUDIENCE $AZURE_TENANT_ID' \
  < deploy/nodeagent/daemonset.yaml | kubectl apply -f -
```

The comments at the top of `daemonset.yaml` and `deployment.yaml` show the envsubst command for the source tree. In the bundle the image path and the tag replace the two variable names in those commands too. envsubst ignores text in its list that is not a variable, so the commands still do the right thing.

### Building them yourself

```
make release
```

This builds all four binaries for linux/amd64 into `dist/` with the release names, `<binary>_$(VERSION)_linux_amd64`, then writes `dist/SHA256SUMS`. It uses the same static build as the release.

`make build` is for development. It writes pie binaries to `bin/`.

## Versions

kanebitsu-kms, kanebitsu-webhook and kanebitsu-node print their version with `-version` and exit. The CLI prints it with `kanebitsu --version`. Release binaries and images report the release tag.

`make build`, `make release`, `make images` and `make buildx` stamp `VERSION`. It defaults to the output of `git describe --tags --always --dirty`, such as `v1.4.2` on a tag or `v1.4.2-3-g1a2b3c4-dirty` after it, and to `dev` outside a git checkout. Pass `VERSION=...` to set it. A plain `go build` reports `dev`.

## CI and releases

### What CI runs

`.github/workflows/ci.yml` runs on every push to any branch and on every pull request. Four jobs run once per module, for the eleven modules in go.work and for `test/vm/swinit`, which builds with `GOWORK=off`:

- `check` runs `go vet` and `go test` with cgo off, like the release builds. The TPM simulator tests need cgo, so they skip here and run in `race`.
- `race` runs `go test -race` with cgo on, so the TPM simulator tests run too.
- `lint` runs golangci-lint v2.16.0 with `.golangci.yml` from the repository root. That config runs the standard linters plus bodyclose, errorlint, goconst, gocritic, gosec, misspell, nakedret, noctx, nolintlint, prealloc, rowserrcheck, sqlclosecheck and unconvert, and govet with shadow. It lints the test files too. Its one exclusion is goconst in test files. A line whose flagged code is the point, such as a test client that offers TLS 1.2 so the server can refuse it, carries `//nolint:<linter> // <reason>`. nolintlint rejects a marker that lacks either part.
- `vulncheck` runs govulncheck v1.11.0.

`build` cross-compiles the four release binaries for linux/amd64 and linux/arm64 with the release's own command, so an arm64 build error shows up before a tag does. `e2e` downloads etcd v3.7.5 and kube-apiserver v1.38.0, checks them against the checksums the two projects publish and runs the end-to-end tests in [e2e.md](e2e.md). The node agent tests there skip, because they need root.

Run the same checks locally:

| Target | What it runs |
|---|---|
| `make lint` | `golangci-lint config verify`, then `golangci-lint run` in every module |
| `make vulncheck` | `govulncheck ./...` in every module |
| `make gosec` | `gosec ./...` in every module with gosec's default rules |
| `make update` | `go get -u -t ./...` and `go mod tidy` in every module with `GOPROXY=direct`, then `go work sync` |

`make lint`, `make vulncheck` and `make gosec` run every module and fail at the end if any module failed. `make update` stops at the first module that fails. `make gosec` runs the standalone gosec, which does not read `.golangci.yml`. Version 2.31.0 has checks that the gosec inside golangci-lint 2.16.0 lacks, such as G409 for HMAC digests compared with `bytes.Equal` and a G402 check for TLS configs that offer no post-quantum key exchange. It exits non-zero on the current tree.

The targets take the tools from where `go install` puts them, `$(go env GOBIN)` or else `$(go env GOPATH)/bin`. `GOLANGCI_LINT`, `GOVULNCHECK` and `GOSEC` override the paths. These are the versions CI pins, plus gosec:

```
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
go install github.com/securego/gosec/v2/cmd/gosec@v2.31.0
```

### Cutting a release

Push a tag that starts with `v`:

```
git tag v1.4.2
git push origin v1.4.2
```

`.github/workflows/release.yml` runs the whole CI workflow first and stops if any job fails. Then it builds the binaries and the deploy bundle, and it builds each image on an amd64 runner and an arm64 runner and joins the two into one index per image. The last job creates the GitHub release with generated notes and uploads the assets and `SHA256SUMS`. A tag with a hyphen in it, such as v1.5.0-rc.1, becomes a prerelease. Running the workflow again for the same tag replaces the assets.

GHCR creates each package private on its first push. After the first release, open each of the two packages under the owner's Packages page and set its visibility to public once. Until then a cluster needs a pull secret for them.

### A second registry

Set the repository variable `KANEBITSU_IMAGE_REPO` to the registry's DNS name and the repository path, for example `registry.example/kanebitsu`, and the release also pushes every tag of both images to `registry.example/kanebitsu/kanebitsu-node` and `registry.example/kanebitsu/kanebitsu-webhook`. Write it without a scheme. If the value does start with one such as `https://`, the release drops it, along with a trailing `/`, and lowercases the rest. Leave it unset and the release pushes to GHCR only.

No secret is needed for it. Once the GHCR tags exist, the release asks GitHub for an OIDC token whose audience is the registry's DNS name alone, `registry.example` in this example. That is the part of `KANEBITSU_IMAGE_REPO` before the first `/`. A registry on a port other than 443 keeps the port, as in `registry.example:5000`. The release logs in to that host as user `oidc` with the token as the password and copies each image from GHCR with `docker buildx imagetools create`.

The registry has to accept that token. Give it a trust for the issuer `https://token.actions.githubusercontent.com` with write access to the two image repositories. The trust's audience must be that same DNS name, `registry.example`, with no `https://`, no path and no trailing `/`. The registry compares the two as exact strings, so a trust audience of `https://registry.example` never matches and `docker login` fails with `unauthorized`. The trust's conditions must match the repository, `patrickdk77/kanebitsu` or your fork, and the tag refs, `refs/tags/v*`.
