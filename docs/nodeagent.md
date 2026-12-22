# kanebitsu-node

kanebitsu-node is a CSI node plugin. It runs as a DaemonSet on every node and puts secrets from AWS Secrets Manager, Google Secret Manager and Azure Key Vault into pods as files on a tmpfs. It refreshes a file when the app opens it again, and only then.

## How it works

A pod asks for secrets with an inline CSI volume that names the driver `secrets.kanebitsu`. Kubelet calls the agent with the pod's name, namespace, UID, service account and service account tokens.

The CSIDriver sets `podInfoOnMount: true`, and it has to stay that way. With it, kubelet writes the `csi.storage.k8s.io/*` volume attributes itself, over any the pod put in its `volumeAttributes`. The agent also refuses a publish unless `csi.storage.k8s.io/ephemeral` is `true` and the target path holds `/pods/<UID>/volumes/` with the UID from `csi.storage.k8s.io/pod.uid`. That check stops a CSIDriver without `podInfoOnMount` from handing a pod another pod's identity, because a pod cannot write its own UID into its spec. The apiserver assigns the UID when it creates the pod. The agent looks for that segment anywhere in the path, so a kubelet with another root directory works too.

The CSIDriver also sets `serviceAccountTokenInSecrets: true`. Kubelet then sends the tokens in the request's secrets instead of the volume context, which can end up in logs. The agent reads the tokens from the secrets when they are there and from the volume context otherwise.

The agent mounts a 4 MiB tmpfs with `mode=0750,nosuid,nodev,noexec` at its staging directory, `/var/lib/kanebitsu-node/mounts/<volume id>`, and bind-mounts it onto the volume's target path. The bind is read-only when the `csi` volume sets `readOnly: true`. For each secret the agent asks the secret source for the value and writes one file in the staging directory. It keeps that file open read-write, then adds a fanotify `FAN_OPEN_PERM` mark through that descriptor. The mark lands on the inode the agent holds, never on whatever the path names later.

From then on every open of a marked file waits for the agent. The agent always allows the open. Before it answers, it decides whether the open is a reload:

1. The first open after the agent wrote the file is the app starting up. The agent allows it as is.
2. An open less than 1 second after the last open the agent served is part of the same reload. Apps often open a file several times when they reload. The agent allows it as is. The 1 second counts from when the agent answered the first open or the last reload. Opens inside the window do not extend it, so an app that opens its file every half second still gets a reload about once a second.
3. Any other open is a reload. The agent asks the secret source for the current value and waits at most 15 seconds. If the value changed, the agent truncates the file and writes the new value through the descriptor it keeps open, before the open goes through, so the app reads the new value. It never writes through the app's mount.

The secret source decides whether a reload costs a cloud API call. Agents share values with each other over mTLS, so most reloads cost none. A reload that fails or times out still lets the app open the file. It reads the old value.

Opens of one file go through these rules one at a time. Opens of different files run in parallel.

Kubelet calls the agent again before the tokens expire, because the CSIDriver sets `requiresRepublish`. On those calls the agent only swaps in the new tokens. It does not fetch secrets or touch the files.

The agent keeps one state file per volume in `/var/lib/kanebitsu-node/volumes/<volume id>.json`. It holds the pod identity, the ServiceAccount annotations, the secret list and the target path. It never holds a token or a secret value. When the agent restarts it reads these files, opens each secret file again through the staging directory, and marks it. It opens with `O_NOFOLLOW` and `O_NONBLOCK`, and skips with a warning anything that is no longer a regular file, such as a FIFO a pod put in place of its secret. Each file gets 2 seconds to open and read, so one bad file cannot keep the CSI socket from coming up. It has no record of earlier opens, so the first open of each file after a restart counts as a reload with attempt 1. The secret source answers that from memory without a cloud call. Until kubelet sends fresh tokens, a reload that needs a cloud call fails and the app reads the old value. If a volume's staging tmpfs is gone, after a node reboot for example, the agent logs it and drops the state, and kubelet's next publish sets the volume up from scratch.

When kubelet unpublishes a volume, the agent removes the marks through its descriptors for the volume's files, then closes them. Then it unmounts the target bind, unmounts the staging tmpfs, and removes both directories.

If the agent stops, the kernel drops its marks and allows every open that was waiting. The files stay readable. They stop refreshing until the agent comes back.

## Volume attributes

| Attribute | Meaning |
|---|---|
| `secrets` | JSON array of secret entries. Required. |
| `region` | AWS region for `aws` entries that have none. Without it the agent's `-default-region` applies. |
| `fileMode` | Octal mode for every file in the volume. Default `0440`. |
| `roleArn` | IAM role for `aws` entries. It overrides the ServiceAccount annotation `eks.amazonaws.com/role-arn`. IAM's trust policy still decides which service accounts may assume the role. |

Each entry in `secrets` has these fields:

| Field | Meaning |
|---|---|
| `provider` | `aws`, `gcp` or `azure`. Empty means `aws`. |
| `id` | The secret, in the provider's form. See below. |
| `region` | AWS region of this secret. |
| `file` | File name inside the volume. A plain name with no `/`. |

Secret IDs by provider:

- `aws` takes a secret name or ARN. AWS looks up a name in the account of the pod's role, so the agent keeps names apart by that account. `prod/db` in two accounts is two secrets, and pods of one account never get the other's value. An ARN already names its account.
- `gcp` takes `projects/P/secrets/S` for the latest version, or `projects/P/secrets/S/versions/V` for a pinned one.
- `azure` takes `https://VAULT.vault.azure.net/secrets/NAME` for the latest version, or the same URL with `/VERSION` for a pinned one.

The agent reads the pod's ServiceAccount and passes its annotations to the secret source. These are the ones it uses:

| Annotation | Provider |
|---|---|
| `eks.amazonaws.com/role-arn` | aws. A volume with `aws` entries fails to publish without this annotation or a `roleArn` attribute. |
| `iam.gke.io/gcp-service-account` | gcp. Optional. With it, the agent impersonates that Google service account. |
| `azure.workload.identity/client-id` | azure |
| `azure.workload.identity/tenant-id` | azure. Optional. Without it, the agent's default tenant applies. |

Root owns every file. The group is the pod's `fsGroup`, which kubelet hands to the driver as the volume mount group, or 0 when the pod sets none. The tmpfs root gets the same group. A non-root app can read its files only when the pod sets `fsGroup` in its securityContext.

### Read-only mounts

Set `readOnly: true` on the `csi` volume, on the container's `volumeMount`, or on both, as the examples do. Reloads keep working. Fanotify opens its event descriptor read-only, which works through a read-only mount, and the agent rewrites files through its own descriptor on the staging directory.

With `readOnly: true` on the `csi` volume, the bind on the target path is read-only from the moment it exists. The agent clones the staging mount with `open_tree(OPEN_TREE_CLONE)`, sets `ro,nosuid,nodev,noexec` on the clone with `mount_setattr`, and only then attaches it to the target path with `move_mount`. Mount propagation copies the bind from the agent's container to the host, and each copy starts with those flags. The host's copy is the one the container runtime binds into the pod, and a plain bind of a read-only mount stays read-only. A bind followed by a read-only remount would not do this, because a remount changes only the agent's own copy and leaves the host's copy writable. A read-write volume goes through the same steps with `nosuid,nodev,noexec`.

## Deploying

The manifests live in `deploy/nodeagent/`:

| File | Contents |
|---|---|
| `namespace.yaml` | The `kanebitsu` namespace. |
| `csidriver.yaml` | The `secrets.kanebitsu` CSIDriver. |
| `rbac.yaml` | The agent's ServiceAccount. It may get any ServiceAccount, and list and watch EndpointSlices in its own namespace. |
| `service.yaml` | Headless Service `kanebitsu-node-peers` with a port named `peer`. The agents find each other through its EndpointSlices. |
| `daemonset.yaml` | The privileged agent and the node-driver-registrar sidecar. |
| `examples/` | `00-namespace.yaml` creates the `shop` namespace the examples use. Then one example pod each for AWS, GCP and Azure, with its ServiceAccount. |

The CSIDriver lists a token audience for each cloud. Delete the audiences your cluster does not use, because kubelet requests a token for every audience in the list. For GCP, set the workload identity provider audience in `GCP_WORKLOAD_IDENTITY_AUDIENCE`. The same value goes into the DaemonSet as `KANEBITSU_GCP_AUDIENCE`, because the agent finds the pod's GCP token by that audience. `AZURE_TENANT_ID` is optional and sets the tenant for ServiceAccounts without the `azure.workload.identity/tenant-id` annotation. In `daemonset.yaml` a variable can stay empty when the cluster does not use that cloud. In `csidriver.yaml`, delete that cloud's entry instead. Never leave an entry with an empty audience. The apiserver accepts it, and kubelet then requests a token for the Kubernetes API itself and hands it to the agent for every pod. The agent drops a token with an empty audience and logs one error per start that names the CSIDriver, but only deleting the entry stops kubelet from sending it.

On a cluster whose apiserver does not know `serviceAccountTokenInSecrets`, delete that line from `csidriver.yaml`. The agent then reads the tokens from the volume context.

Peers talk HTTPS with mutual TLS. The DaemonSet mounts the Secret `kanebitsu-node-tls`, which needs `tls.crt`, `tls.key` and `ca.crt`. Every kanebitsu TLS link requires ML-DSA certificates, and cert-manager cannot issue those yet, so make them with `kanebitsu pki` as the commands below do. An agent accepts a peer only when its certificate chains to `ca.crt`, has an ML-DSA key, lists both serverAuth and clientAuth, and has a common name from `-peer-names`. `pki issue --server --client` gives it both usages. Every node can share one certificate.

Use a CA for node agents only. A peer can read every secret value the agents hold and push new ones. The name check keeps out an admin or master certificate from a shared CA, but anyone who can issue certificates from that CA can also issue one named `kanebitsu-node`.

`KANEBITSU_IMAGE_REPO` is the registry path the agent image was pushed to (see [packaging.md](packaging.md)). Set it with the other values, then make the certificates and apply:

```
export KANEBITSU_IMAGE_REPO=registry.example/kanebitsu
export KANEBITSU_IMAGE_TAG=latest
export GCP_WORKLOAD_IDENTITY_AUDIENCE=//iam.googleapis.com/projects/NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER
export AZURE_TENANT_ID=00000000-0000-0000-0000-000000000000
kanebitsu pki ca --cn kanebitsu-node-ca --out node-ca
kanebitsu pki issue --ca node-ca --cn kanebitsu-node --server --client --out node-tls
kubectl apply -f deploy/nodeagent/namespace.yaml
kubectl -n kanebitsu create secret generic kanebitsu-node-tls \
  --from-file=node-tls/tls.crt --from-file=node-tls/tls.key --from-file=node-tls/ca.crt
envsubst '$GCP_WORKLOAD_IDENTITY_AUDIENCE' < deploy/nodeagent/csidriver.yaml | kubectl apply -f -
kubectl apply -f deploy/nodeagent/rbac.yaml -f deploy/nodeagent/service.yaml
envsubst '$KANEBITSU_IMAGE_REPO $KANEBITSU_IMAGE_TAG $GCP_WORKLOAD_IDENTITY_AUDIENCE $AZURE_TENANT_ID' < deploy/nodeagent/daemonset.yaml | kubectl apply -f -
```

`pki issue` writes `tls.crt`, `tls.key` and a copy of `ca.crt` to `node-tls`. The CA key stays in `node-ca` and never goes into the cluster. The certificate is valid for 365 days unless you pass `--days`.

The DaemonSet mounts `/var/lib/kubelet` with Bidirectional mount propagation, so the target bind mounts reach the host and the pods. It mounts `/var/lib/kanebitsu-node` the same way, so the staging mounts stay on the host when the agent restarts and the new agent can open the files again. The agent needs `privileged: true` for the mounts and for fanotify permission events.

The agent calls `mlockall`, so every page it maps stays resident and counts against its memory limit. The image builds it without cgo, because with cgo every OS thread gets an 8 MiB glibc stack and `mlockall` keeps all of it resident. In a kind cluster the agent held about 165 MiB on its first start on a node and about 178 MiB after 1.3 million opens. `daemonset.yaml` requests 256Mi and sets the limit to 512Mi. The value map grows with the number and size of the secrets in use, so keep the limit well above the idle figure.

## Flags

A flag given on the command line wins over its environment variable.

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `-endpoint` | | `unix:///csi/csi.sock` | CSI socket. Only `unix://` works. |
| `-node-name` | `NODE_NAME` | | Node name. Required. The agent skips its own peer endpoint by this name. |
| `-state-dir` | | `/var/lib/kanebitsu-node` | Holds the per-volume state files in `volumes/` and the staging mounts in `mounts/`. |
| `-kubeconfig` | | empty | Kubeconfig file. Empty means the in-cluster config. |
| `-namespace` | `POD_NAMESPACE` | | Namespace of the peer Service. |
| `-peer-service` | | `kanebitsu-node-peers` | Headless Service whose endpoints are the peers. |
| `-peer-port-name` | `KANEBITSU_PEER_PORT_NAME` | empty | Name of the peer port in the Service's EndpointSlices. Empty means the first port. The DaemonSet sets `peer`. |
| `-listen` | | `:8443` | Peer HTTPS address. |
| `-tls-cert` | | `/etc/kanebitsu-node/tls/tls.crt` | Peer certificate. |
| `-tls-key` | | `/etc/kanebitsu-node/tls/tls.key` | Peer key. |
| `-tls-ca` | | `/etc/kanebitsu-node/tls/ca.crt` | CA that signs every peer certificate. |
| `-peer-names` | `KANEBITSU_PEER_NAMES` | `kanebitsu-node` | Comma-separated common names a peer certificate may carry. The agent refuses a peer with any other name, as client and as server. |
| `-default-region` | `AWS_REGION`, else `AWS_DEFAULT_REGION` | | AWS region for secrets that name none. |
| `-gcp-audience` | `KANEBITSU_GCP_AUDIENCE` | | GCP workload identity provider audience, the same one the CSIDriver requests a token for. `gcp` entries fail without it. |
| `-azure-tenant-id` | `KANEBITSU_AZURE_TENANT_ID` | | Azure tenant for ServiceAccounts without the `azure.workload.identity/tenant-id` annotation. |
| `-allow-ttl` | | `5m` | How long a pod's successful read lets other pods with the same identity get the shared value. |
| `-check-interval` | | `1m` | Shortest time between two cloud checks of one secret. |
| `-per-pod-allow` | | `false` | Tie allow decisions to the pod UID as well. |
| `-peer-timeout` | `KANEBITSU_PEER_TIMEOUT` | `2s` | Deadline for one update to one peer. |
| `-snapshot-timeout` | `KANEBITSU_SNAPSHOT_TIMEOUT` | `10s` | Deadline for fetching one peer's snapshot at start. |
| `-start-timeout` | `KANEBITSU_START_TIMEOUT` | `30s` | How long start waits for the peer list and a snapshot. After that the agent runs without them and keeps watching for peers. |
| `-cloud-timeout` | `KANEBITSU_CLOUD_TIMEOUT` | `10s` | Deadline for the cloud calls of one secret fetch or version check. |
| `-log-level` | | `info` | `debug`, `info`, `warn` or `error`. |
| `-version` | | | Print the version and exit. |

## Cloud SDK settings

The agent also reads these standard cloud SDK variables. `daemonset.yaml` lists them, commented out, on the agent container. They change where the agent sends its cloud calls, and for AWS which CAs it trusts. They never change whose credentials it uses. Every call runs on credentials made from the pod's own token. For AWS the agent never builds the SDK's default credential chain, so node keys, the node's web identity and the instance role play no part.

| Variable | Effect |
|---|---|
| `AWS_ENDPOINT_URL` | Endpoint for both STS and Secrets Manager, such as a VPC endpoint. |
| `AWS_ENDPOINT_URL_STS` | Endpoint for STS. It wins over `AWS_ENDPOINT_URL`. |
| `AWS_ENDPOINT_URL_SECRETS_MANAGER` | Endpoint for Secrets Manager. It wins over `AWS_ENDPOINT_URL`. |
| `AWS_CA_BUNDLE` | PEM file of CAs for the AWS endpoints. The agent fails at start when the file is missing, so mount it with the `ca-bundle` volume that `daemonset.yaml` shows. |
| `AWS_USE_FIPS_ENDPOINT` | `true` sends AWS calls to the FIPS endpoints. |
| `AWS_USE_DUALSTACK_ENDPOINT` | `true` asks for dual-stack endpoints. |
| `AZURE_AUTHORITY_HOST` | Entra ID authority for the token exchange, for a sovereign cloud. |
| `GOOGLE_CLOUD_UNIVERSE_DOMAIN` | Domain for the GCP STS, IAM credentials and Secret Manager calls. The default is `googleapis.com`. |

The Azure token scope follows the vault's host. A secret in `https://VAULT.vault.azure.net` gets a token for `https://vault.azure.net/.default`, and a vault in a sovereign cloud gets a token for that cloud's vault domain. A pod's token for one vault domain never goes to a vault in another.

## Details

Smaller rules the sections above leave out:

- The previous-read time the agent hands the secret source is when it answered the last open that was not a repeat. The secret source uses it to skip a cloud call when any agent checked the secret after that read.
- A rewrite does not make the file fresh again. The next open more than 1 second later is a reload with attempt 1.
- The 15 second limit on a reload holds even when the secret source ignores it. The agent drops the late answer and the app reads the old value.
- An answer with no value counts as a failure, so the agent never blanks a file. The agent writes an empty value like any other.
- Provider names ignore case and surrounding spaces. The volume's `region` attribute applies only to `aws` entries.
- The agent reads the pod's ServiceAccount once, when it first publishes a volume, and keeps the annotations in the state file. A republish only swaps tokens, so a changed annotation reaches only volumes published after the change. If the read fails, publish returns `Unavailable` and kubelet retries.
- A publish or unpublish for a volume that the agent is still handling returns `Aborted`, and kubelet retries.
- Two entries with the same `file` fail the publish.

## Logs

The agent logs JSON to stderr, client-go's lines included. A reload that rewrote a file logs at info. A reload that failed or timed out logs at warn with the error. Unchanged reloads log at debug.

A refused publish logs `CSI call failed` at warn. Examples are a role whose trust policy does not admit the pod's service account, or a ServiceAccount without a role. The pod stays in ContainerCreating with a `FailedMount` event that carries the same error, and kubelet retries the publish with backoff. When the refusal comes from AWS, each retry costs one more `AssumeRoleWithWebIdentity` call.

## Requirements

- Linux 5.12 or later with fanotify permission events, `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`. The target bind needs `open_tree`, `mount_setattr` and `move_mount`.
- Kubernetes 1.26 or later, for CSI ephemeral volumes with token requests and fsGroup handed to the driver.
