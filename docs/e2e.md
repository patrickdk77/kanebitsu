# End-to-end tests

The `e2e` module tests etcd encryption against real components. etcd and kube-apiserver come from their official releases, and the test builds `kanebitsu-kms` and the `kanebitsu` CLI from this workspace. It needs no root, no TPM and no cloud account. Each run picks random localhost ports and works in a new temp directory. The secret delivery tests further down need root and run in a VM.

## What the test covers

`TestKeyringLifecycle` takes one cluster through a full key rotation.

1. It starts etcd with TLS client authentication, then the plugin with its sockets in the temp directory. The plugin runs as you, with `kmsAllowUIDs` set to your UID and no TPM.
2. `kanebitsu init` writes record 1, signed with an ssh key the test generates. The first key opens with a password or a post-quantum age identity. A wrong passphrase leaves it locked and the right one opens it. `kanebitsu status` also runs once over the plugin's mTLS listener with ML-DSA certificates.
3. kube-apiserver starts with an EncryptionConfiguration whose `kanebitsu` KMS v2 provider points at the plugin's socket. The test creates five Secrets in two namespaces and reads each one straight from etcd. It checks the `k8s:enc:kms:v2:kanebitsu:` prefix, the key ID inside the EncryptedObject, and that the plaintext is not there. `kanebitsu scan-etcd` has to agree.
4. The plugin restarts and comes back locked. The apiserver's `/healthz/kms-providers` turns unhealthy, and `kanebitsu unlock` with the password brings it back.
5. `key stage` makes a second key under a password and a post-quantum `age1pq1` recipient. `key activate` refuses it while it is locked. The age identity opens it, and then `key activate` goes through. Once a new write lands under the new key, `kanebitsu rewrite` re-encrypts every Secret and `scan-etcd --want` confirms it.
6. `key retire` is refused for the old key, because activating the new key already retired it. `key archive` archives it.
7. The plugin and the apiserver both restart, so no DEK stays cached anywhere. The apiserver reports unhealthy until the age identity opens the second key, and the plugin then opens the archived key from its archive.
8. The test writes back one Secret's etcd value from before the rewrite, which is under the archived key, and reads it through the apiserver. A last rewrite moves it to the new key.

At the end the plugin has to exit 0 on SIGTERM, and none of its logs may hold an ERROR line.

## Getting the binaries

The test was last run with these releases. Other versions are untested.

| Binary | Version | Download | SHA-256 |
|---|---|---|---|
| etcd | v3.7.5 | https://github.com/etcd-io/etcd/releases/download/v3.7.5/etcd-v3.7.5-linux-amd64.tar.gz | c94423a71b2fd7ce4f291968ae7d7bc76194ee16b99d2d8a83001f25f64712b4 (tarball), 8820a9eb86c3de04cb302bf652832af606f6188446fd70013d42479b17c13f6d (etcd binary inside) |
| kube-apiserver | v1.38.0 | https://dl.k8s.io/release/v1.38.0/bin/linux/amd64/kube-apiserver | de50ec2634148f2682dd83842f5c601a37cca5a4ba76553b830019d6a9a8ef68 |

The commands below fetch both, check them against the checksums the projects publish, and put the two binaries in one directory. `BIN` can be any directory.

```sh
BIN=/tmp/kanebitsu-e2e-bin
mkdir -p "$BIN/dl" && cd "$BIN/dl"
curl -fsSLO https://github.com/etcd-io/etcd/releases/download/v3.7.5/etcd-v3.7.5-linux-amd64.tar.gz
curl -fsSLO https://github.com/etcd-io/etcd/releases/download/v3.7.5/SHA256SUMS
grep ' etcd-v3.7.5-linux-amd64.tar.gz$' SHA256SUMS | sha256sum -c -
curl -fsSLO https://dl.k8s.io/release/v1.38.0/bin/linux/amd64/kube-apiserver
curl -fsSLO https://dl.k8s.io/release/v1.38.0/bin/linux/amd64/kube-apiserver.sha256
echo "$(cat kube-apiserver.sha256)  kube-apiserver" | sha256sum -c -
tar -xzf etcd-v3.7.5-linux-amd64.tar.gz
install -m 0755 etcd-v3.7.5-linux-amd64/etcd kube-apiserver "$BIN/"
```

## Running

From the `e2e` directory:

```sh
source ../scripts/env.sh
KANEBITSU_E2E_BIN=$BIN go test -count=1 -v -timeout 20m ./...
```

Without `KANEBITSU_E2E_BIN` the test skips. With it set and a binary missing, the test fails. A run takes about two and a half minutes. Most of that is the apiserver's KMS health cache, which keeps a healthy answer for 20 seconds, so the test waits that long to see the plugin go unhealthy and to see the new key ID.

`-v` prints every CLI command with its output and exit status. When the test fails it keeps its temp directory and prints the path. `logs/` there holds one file per process start, such as `etcd-1.log` and `kanebitsu-kms-2.log`, next to the configs, the certificates and the plugin's state. A passing run removes the directory.

The temp directories go under `TMPDIR`. Keep that path short, because the plugin's unix sockets live there and a socket path has to fit in 107 bytes.

## Certificates

Every kanebitsu certificate comes from `pqtls`, so the plugin's mTLS listener, the CLI's admin client and the apiserver's serving certificate are ML-DSA-65. etcd gets a separate ECDSA CA. The official etcd v3.7.5 binary is built with Go 1.26.12, which cannot read an ML-DSA key, and etcd stops with `tls: failed to parse private key`. The etcd server certificate also carries clientAuth, because etcd's JSON gateway dials etcd's own gRPC port with it. The test reads and writes raw etcd values through that gateway.

## Flags the test needs

- The memory cap is opt-in. `scripts/env.sh` limits each process to 8 GiB of address space, but only when you source it, as the commands under "Running" do, or run make with `GO_ENV='source scripts/env.sh &&'`. etcd maps its database at 10 GiB by default and fails under that cap, so the test always passes `--quota-backend-bytes 536870912`. etcd then maps 1.1 times the quota.
- kube-apiserver refuses a loopback `--advertise-address` while its endpoint reconciler runs, so the test passes `--endpoint-reconciler-type none`.
- The CLI runs in its own session with no controlling terminal, so it reads passphrases from stdin.

## Two masters and the webhook

`TestTwoMastersWebhookRelay` runs two masters, `m1` and `m2`, against one etcd. Each master has a simulated TPM, a plugin and a kube-apiserver that encrypts through that plugin. The real `kanebitsu-webhook` serves both. The test builds the webhook next to the plugin and the CLI, and a run takes about a minute.

The test needs a cgo build, because the go-tpm-tools simulator is C code, and it skips without one. It needs `/dev/ptmx`, but no root, no TPM device and no swtpm.

### Simulated TPMs

The plugin opens its TPM by path, writes a command and reads the whole response with one read, as it does with `/dev/tpmrm0`. For each master the test starts a copy of its own binary with the argument `serve-simulated-tpm`. That process runs the simulator behind a pseudo-terminal in raw mode and puts a symlink to the terminal at the master's `tpm.device`. Each master gets its own process, because the simulator library holds one TPM per process. The simulator outlives plugin restarts, so a restarted plugin finds the same seeds and loads its key blobs again.

### Setup

- Four admins make ML-DSA keys with `kanebitsu signer keygen`. alice, bob and carol form a 2-of-3 signer set, which is the bootstrap set of both plugins, the webhook and the CLI. dave is not in it.
- Every certificate is ML-DSA from pqtls. The webhook runs with `clientAuth: all`. The plugins reach it with their node certificates through `tang.servers` entries, and the CLI with the admin certificate in `webhook.cert`.
- The webhook reads the chain from both masters. Each master lists the other as a peer, and both list the webhook's CN in `peerNames`.

### What it checks

1. alice writes record 1 with `init --out` and the policy `1 of [tpm:m1, age:<age1pq1 recipient>]`. A push of that file with one signature is refused. bob adds his signature with `record sign` and carol runs `record push`. Every later record goes through the same three commands, and after each push the test waits until both masters hold the same chain. m1's TPM opens key 1.
2. `node add m2` fetches m2's node info from its plugin. A `slot add` of `tpm:m2`, pushed to m1, reaches m2 through m1's forward, and m2's TPM opens key 1.
3. Both apiservers start. Secrets written through one read back through the other, and etcd holds them under key 1.
4. `key stage` makes key 2 under `2 of [tang:<webhook URL>/?thp=...&kem=...&attest=tpm, age:<age1pq1 recipient>]`, with both thumbprints from `webhook thumbprint`. Each master sends one attested request that names the age slot as an operator slot.
5. Three CLI processes sign the approval body the webhook stored for m1's request. alice runs `webhook approve ID --identity FILE`, which seals the age share to m1's TPM and posts it with her signature. dave signs the stored body and gets 403. bob's signature makes two of three, and m1 opens key 2 with that one request. While a master lacks key 2, `key activate` is refused and names that master.
6. For m2's request bob signs first without inputs, and carol relays the share with the deciding signature.
7. The activation record goes to m2 and reaches m1 through m2's forward. After `rewrite`, etcd holds every secret under key 2 and both apiservers read them.
8. m1 restarts. Its TPM opens key 1 again, but key 2 stays locked and m1's apiserver reports the KMS provider unhealthy. carol approves the one new request with the age identity and alice adds the second signature. m1 accepts one relayed input and opens key 2.
9. Key 3 has the same policy shape, with a tang URL that points at a proxy in the test. The proxy forwards everything to the webhook, but it rewrites the slot in m1's unlock context after m1 attested it. The webhook refuses that one request with an attestation error, and m1 reports key 3 as denied. m2's request goes through the same proxy untouched, so it is held, approved and opens key 3.
10. Nothing is left pending. Both plugins exit 0 on SIGTERM, and no plugin or webhook log has an ERROR line.

The test counts webhook requests from the webhook's `recovery pending`, `recovery answered` and `recovery refused` log lines, and prints one `RESULT` line per stage.

## Secret delivery, the node agent

`TestNodeAgent` runs two `kanebitsu-node` agents, `node-a` and `node-b`, against the same etcd and kube-apiserver and a fake AWS that lives in the test process. The test plays kubelet. It calls each agent's CSI socket with NodePublishVolume and NodeUnpublishVolume, and it reads the secret files through the target paths the way an app would. `TestNodeAgentPerPodAllow` starts the same cluster with `-per-pod-allow`.

Both tests skip unless `KANEBITSU_E2E_BIN` is set and they run as root with CAP_SYS_ADMIN, because the agents mount tmpfs and use fanotify permission events. Run them in a VM with the runner in [test/vm](../test/vm/README.md), not on your workstation. When `kanebitsu-node` sits in `KANEBITSU_E2E_BIN` the tests use that binary. Otherwise they build one from the workspace. `rbac.yaml` comes from `deploy/nodeagent` when the tests run in the source tree, and from `KANEBITSU_E2E_BIN` otherwise.

### Setup

- The apiserver gets the `kanebitsu` and `team-a` namespaces, two ServiceAccounts with `eks.amazonaws.com/role-arn` annotations (`app` and `batch`), the headless Service `kanebitsu-node-peers` and one EndpointSlice that lists both agents with their node names.
- The agents listen for peers on two local addresses that are not loopback, `192.0.2.11` and `192.0.2.12` by default. Set `KANEBITSU_E2E_PEER_IPS` to two other addresses if you need to. The VM's init adds both to `lo`, and the test fails at once when they are missing.
- The agents reach the apiserver as the ServiceAccount from `deploy/nodeagent/rbac.yaml`, not as an admin. "RBAC" below has the details.
- Each agent has its own state dir, CSI socket and ML-DSA peer certificate with CN `kanebitsu-node`, plus `-check-interval 10s`. `TestNodeAgent` adds `-allow-ttl 25s` and takes about 80 seconds. `TestNodeAgentPerPodAllow` adds `-allow-ttl 1m`, and the two tests together take about 100 seconds.
- Tokens come from the apiserver's TokenRequest API, one for `sts.amazonaws.com` and one for `api://AzureADTokenExchange`, both in `csi.storage.k8s.io/serviceAccount.tokens` in the request's secrets, where kubelet puts them when the CSIDriver sets `serviceAccountTokenInSecrets: true`. The fake STS checks each token with a TokenReview for the `sts.amazonaws.com` audience and matches the subject against the role's trust list.

### How the agents reach the fake AWS

The agent reads `AWS_ENDPOINT_URL_STS`, `AWS_ENDPOINT_URL_SECRETS_MANAGER` and `AWS_CA_BUNDLE`, as docs/nodeagent.md says. The test leaves them unset, so the agents call the real AWS host names, as they would in a cluster. The SDK's default HTTP transport still reads the proxy variables, and Go reads `SSL_CERT_FILE` for the system roots. Each agent therefore gets `HTTPS_PROXY` pointing at its own CONNECT proxy in the test, `NO_PROXY` for loopback and the peer range, and `SSL_CERT_FILE` with the fake's ECDSA CA. Each proxy tunnels only to `sts.us-east-1.amazonaws.com` and `secretsmanager.us-east-1.amazonaws.com` and refuses everything else. The proxy also tags the connection, so the fake counts every call by agent, role, action and result.

The fake serves `AssumeRoleWithWebIdentity` in the awsQuery protocol, and `GetSecretValue` and `DescribeSecret` in awsJson1_1, with version stages the test moves. Revoking a role makes STS refuse new sessions and Secrets Manager refuse the old session keys.

### RBAC

The test applies `rbac.yaml` the way an admin would and gives the agents a token for its ServiceAccount.

1. It sends each object in the file to the apiserver with the admin token. Those are the ServiceAccount `kanebitsu/kanebitsu-node`, the ClusterRole and ClusterRoleBinding `kanebitsu-node`, and the Role and RoleBinding `kanebitsu/kanebitsu-node-peers`. Each document goes as `application/yaml`, so the apiserver does the YAML decoding. The test only splits the file on `---` lines and reads the top-level `kind:` line to pick the collection URL. Any other kind fails the test.
2. It mints a token for that ServiceAccount with TokenRequest and no audience, so the token gets the apiserver's own audience like a pod's default token.
3. It waits up to 30 seconds until the token can GET the `team-a/app` ServiceAccount and list the peer EndpointSlices. New grants take a moment to reach the authorizer, and an agent started before that would log a refused list.
4. It checks that listing Secrets with the token gets 403 for `system:serviceaccount:kanebitsu:kanebitsu-node`, which shows the agents do not run with admin rights.
5. It writes `agent.kubeconfig` with the token, and both agents get it through `-kubeconfig`.

At the end the test reads every agent log for "forbidden", in any case, and for the warning "endpointslice cache did not sync". A match fails the test. The functional checks catch a missing grant too. Without `get` on ServiceAccounts every publish fails, and without `list` and `watch` on EndpointSlices the agents find no peers.

### What it checks

1. Three pods on `node-a` publish a cold secret at once while the fake holds GetSecretValue for 1.5 seconds. The secret costs one STS call and one GetSecretValue, and all three publishes wait for that one fetch. The file holds the value with mode 0440 and group 2000 on a read-only bind, and the first open makes no call.
2. A pod on `node-b` mounts the same secret with no call, from the value and decision `node-a` sent it.
3. The first reload is served from memory. The second one costs a DescribeSecret. After that, 14 reloads on both nodes within `-check-interval` cost nothing, and the first reload after it checks again.
4. A rotation adds AWSPENDING. The next check marks the entry pending, and the reload 1.3 seconds later checks again despite the interval. The test then posts a peer confirmation with a future `limitUntil`. The open right after it skips the check, since a confirmation came after the previous read, and the open after that checks anyway because the entry is pending. Once AWSCURRENT moves, the reload fetches and rewrites the file before the open returns, and the pods on both nodes read the new value with no further call.
5. A pod using the `batch` role mounts with its own fetch. Then the role is revoked. Until `-allow-ttl` has passed since its last read, it still gets the shared value, because its allow decision is still live. After that, its reloads fail with AccessDenied and its file keeps the old value. A new `batch` pod fails to publish and leaves no mounts behind.
6. `node-b` stops, and its files stay readable. While it is down the secret rotates and `node-a` picks up the new version. After `node-b` restarts, it restores both volumes and copies the snapshot from `node-a`. The first open of the `app` pod's file rewrites it with no call. The `batch` pod keeps its old value, because a restored pod has no token until kubelet republishes. A republish costs no call.
7. Unpublishing every volume leaves no mounts, staging dirs, targets or state files.
8. Only the two regional AWS hosts were called and nothing was refused, both agents exit 0 on SIGTERM, and neither log has an ERROR line, a forbidden API call or an unsynced peer list.

The log prints one `RESULT` line per check, the RBAC check included, and the full call table.

### With -per-pod-allow

`TestNodeAgentPerPodAllow` runs both agents with `-per-pod-allow`, `-allow-ttl 1m` and `-check-interval 10s`. Every pod uses the `app` identity. The flag keys allow decisions and shared fetches by pod UID as well, so a pod needs its own live decision before it gets a shared value.

1. Two pods on `node-a` mount at once while the fake holds GetSecretValue for 1.5 seconds, and each makes its own fetch, with one STS call and one GetSecretValue each.
2. A pod on `node-b` makes its own fetch, although `node-b` already holds the value and both pods' decisions from `node-a`.
3. A pod that reloads its own file six times makes no fetch.
4. Once one pod on `node-a` has fetched a new version, the other pod on `node-a` and the pod on `node-b` reload it on their own decisions with no call.
5. NodeUnpublishVolume removes every mount, staging dir, target and state file.

The RBAC check and the end checks of `TestNodeAgent` run here too.

The first two checks are what the flag changes. Without it, `TestNodeAgent` shows the opposite on the same code. A reload of an unchanged entry never looks at a decision, so the third check passes with or without per-pod keys. That is why the fourth check makes two pods take a version that a third pod fetched. The agent serves it only when the reading pod's own decision is live, and fetches otherwise.

### Running them in a VM

The runner in [test/vm](../test/vm/README.md) boots the host's running kernel under KVM and runs the tests as root inside it. For the `nodeagent` set it gives the guest 4 vCPUs and 4 GiB, no disks and no network device. The guest's init brings `lo` up, adds the two peer addresses and runs the e2e test binary with `-test.run=^TestNodeAgent` and `KANEBITSU_E2E_BIN=/bundle`. A run takes about 100 seconds.

From the workspace root, with etcd and kube-apiserver in `$BIN` from "Getting the binaries":

```sh
source scripts/env.sh
CGO_ENABLED=0 go test -c -o test/vm/nodeagent/bin/e2e.test ./e2e
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o test/vm/nodeagent/bin/kanebitsu-node ./nodeagent/cmd/kanebitsu-node
install -m 0644 deploy/nodeagent/rbac.yaml test/vm/nodeagent/bin/rbac.yaml
install -m 0755 "$BIN/etcd" "$BIN/kube-apiserver" test/vm/nodeagent/bin/
(cd test/vm/swinit && GOWORK=off CGO_ENABLED=0 go build -o ../bin/swinit .)
test/vm/run-vm.sh nodeagent
```

`test/vm/run.sh nodeagent` runs the same binary as root on a disposable VM that already has the two addresses on an interface, in a private mount namespace. [test/vm/README.md](../test/vm/README.md) covers both scripts, their settings and their output.
