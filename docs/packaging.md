# Packaging

kanebitsu-node and kanebitsu-webhook run in Kubernetes and get container images. All four binaries also build as static downloads for linux/amd64. That is how kanebitsu-kms gets onto the control-plane nodes and the kanebitsu CLI onto admin machines.

## Container images

| Image | Dockerfile | Entrypoint | User |
|---|---|---|---|
| kanebitsu-node | `build/kanebitsu-node.Dockerfile` | `/usr/local/bin/kanebitsu-node` | 0:0 |
| kanebitsu-webhook | `build/kanebitsu-webhook.Dockerfile` | `/usr/local/bin/kanebitsu-webhook` | 65532:65532 |

Build both from the repository root:

```
export KANEBITSU_IMAGE_REPO=registry.example/kanebitsu
export KANEBITSU_IMAGE_TAG=latest
make images
```

`make images` runs `docker build --platform linux/amd64` once per Dockerfile, with the repository root as the context. It tags the images `$KANEBITSU_IMAGE_REPO/kanebitsu-node:$KANEBITSU_IMAGE_TAG` and `$KANEBITSU_IMAGE_REPO/kanebitsu-webhook:$KANEBITSU_IMAGE_TAG`. Without the variables the tags are `kanebitsu/<name>:latest`. It does not push. `make -n images` prints the two commands without running them. The images are amd64 only.

Each Dockerfile builds in `golang:1.27-trixie` with the same command as `make build`, `CGO_ENABLED=0 go build -trimpath -buildmode=pie -ldflags "-s -w"`, and copies the binary into `gcr.io/distroless/base-debian13`. The builds turn cgo off. With cgo every OS thread gets an 8 MiB glibc stack, and the `mlockall` in kanebitsu-node and kanebitsu-kms keeps all of it resident. A pie binary without cgo links no library, but it still has the ELF interpreter `/lib64/ld-linux-x86-64.so.2`, so the runtime image needs the glibc loader. The distroless base image has it, plus CA certificates and tzdata, and no shell. An Alpine runtime has no glibc loader, and these binaries do not start there.

The build context is the whole workspace. go.work lists every module, and `go build` stops with an error when any of them is missing, even for a binary that does not import it. `.dockerignore` leaves out `.git`, `.work`, `bin`, `build`, `deploy`, `dist`, `docs`, `test`, top-level Markdown files, test files and `testdata`.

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

envsubst turns an unset variable into an empty string, which leaves a broken image name such as `/kanebitsu-node:`, so export both first. docs/nodeagent.md has the other steps.

Pin `KANEBITSU_IMAGE_TAG` to a release tag in production. With `latest` and no `imagePullPolicy`, Kubernetes uses `Always`, so kubelet pulls the image every time a pod starts.

## Release binaries

```
make release
```

This builds all four binaries for linux/amd64 into `dist/` with `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w"`, then writes `dist/SHA256SUMS`.

| File | Binary | Install as |
|---|---|---|
| `kanebitsu-kms_linux_amd64` | KMS v2 plugin | `/usr/local/bin/kanebitsu-kms`, see docs/kmsplugin.md |
| `kanebitsu_linux_amd64` | admin CLI | `kanebitsu` |
| `kanebitsu-webhook_linux_amd64` | webhook, for hosts outside Kubernetes | `kanebitsu-webhook` |
| `kanebitsu-node_linux_amd64` | node agent | `kanebitsu-node` |

Unlike `make build` and the images, the release binaries are not pie. They are fully static with no ELF interpreter, so they run on glibc and musl systems alike. `file` reports them as statically linked.

Check a download and install the plugin:

```
sha256sum -c --ignore-missing SHA256SUMS
install -m 0755 kanebitsu-kms_linux_amd64 /usr/local/bin/kanebitsu-kms
```

`make build` is for development. It writes pie binaries to `bin/`.
