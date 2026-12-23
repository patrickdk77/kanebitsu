# kanebitsu-kms

kanebitsu-kms is the KMS v2 plugin for kube-apiserver. It runs as a systemd service on every control-plane node. kube-apiserver sends it DEK seeds, and the plugin seals and opens them with the root key K. The plugin unlocks K at start from the keyring's slots, keeps the signed keyring chain, shares the chain with the other masters, and serves the admin API that the `kanebitsu` CLI talks to.

## Start

1. The plugin calls `mlockall` and `PR_SET_DUMPABLE 0`. If `mlockall` fails it logs a warning and keeps going.
2. It checks `bootstrapSigners` with the rules for every record's signer set. Each key must parse under its type and `alg`, an `mldsa` key needs `alg: ML-DSA-65`, and no two entries may share a public key. A set that fails could never verify record 1, so the plugin exits with an error.
3. It loads `stateDir/chain.json` and fetches the chain from every peer. It adopts the longest peer chain that extends the stored one and verifies against `bootstrapSigners` and the generation store. If no peer chain qualifies, it verifies the stored chain. It writes an adopted chain to chain.json before it moves the generation store. A stored chain that does not verify leaves the plugin running with no keys until someone pushes a valid chain.
4. It unlocks every staged, active and retiring key with the automatic slots, in the background. An archived key opens through the key named in its `wrappedBy` once that key is loaded.
5. It serves KMS v2 on `kmsSocket`, the admin API on `adminSocket`, and the admin and peer API over mTLS on `peerListen`.

### Unlock order

`unlockOrder` lists the slot types the plugin may use to unlock, in order. The plugin tries each key in passes. The first pass may use only the first type, the second pass the first two, and so on. A pass runs only when its newly added type appears in the key's policy. With the default order, a key that this node's TPM can open by itself never calls AWS and never asks a human through tang.

The plugin never unlocks with a type that is missing from `unlockOrder`, but it can still wrap new slots of that type. `gcpkms` and `azurekv` are not in the default order. Add them if you want masters to unlock with them.

Any error from a slot counts as that slot failing. A cloud outage, a denied KMS call and a deleted key all count the same. The plugin goes on to the next slot and the next pass, and `GET /v1/status` shows each failed slot with its error under the key. A slot whose type the pass leaves out shows `TYPE slots are not tried in this pass`.

The plugin logs every unlock at info level with the key ID and the slot IDs it used. A key that opened without any `tpm` slot gets a second line at warn level.

`GET /v1/status` lists the age and password slots of every key that is not loaded under `pending`, with the wrapped bytes. An admin can decrypt an age slot locally and send the secret with `POST /v1/unlock`. The plugin keeps operator input per key until the key opens, so two admins can fill a 2 of 3 age group one after the other. A retry that brings operator input leaves tang out, so it never waits on an approval. A tang secret the plugin already holds for that key still counts. A `POST /v1/unlock` with an empty `slotId` retries the key without adding input, and asks tang again unless an automatic attempt is still waiting on it. Use it after an AWS or webhook outage ends, because nothing retries on a timer.

While a key is locked, the plugin keeps every secret a slot returned for it. A later pass, an operator retry or a retry after relayed input uses the kept secret and does not call that slot's backend again. One approval on the webhook is enough, even when the age input for the same key arrives later. A kept secret counts only while its slot in the record has the same type, params and wrapped bytes. New operator input for a slot replaces the kept secret of that slot.

Operator input and kept slot secrets live in locked memory only. The plugin wipes both when the key opens, when its check value changes, when it leaves the record and when the plugin stops. A new record that removes or changes a slot wipes that slot's kept secret.

### Admin keys through the webhook

A tang slot on its own trusts the webhook. Whoever holds the webhook's exchange key and a copy of the keyring can open it with no approval at all. So pair the tang slot with admin age slots, for example `2 of [tang:URL, age:RECIPIENT]` or `2 of [tang:URL, 2 of [age:A, age:B, age:C]]`. Use `age1pq1` recipients, or a hardware key through an age plugin. The private keys stay with the admins.

When the plugin asks a tang slot of such a key, the request names the key's age and password slots that are in `unlockOrder`. Those are the slots `GET /v1/status` lists as pending. The names travel in the attested unlock context, so the slot needs `attest=tpm`. An admin answers with `kanebitsu webhook approve ID --identity FILE`. The CLI decrypts the age slots locally and seals each secret to this node's TPM keys, bound to the cluster, the key, the slot and the hash of this one request. The webhook returns the sealed inputs with the approval and cannot open them.

The plugin opens each input with its own TPM. It refuses an input sealed for another request, node, key or slot, and an input for a slot the request did not name, and logs each refusal at warn. An input that opens becomes operator input for its slot, as if it came through `POST /v1/unlock`. For a password slot it becomes the passphrase. The key's check value catches a wrong secret. The plugin then retries the key with the kept tang secret, so one unlock costs the webhook one request.

A node without a TPM cannot open relayed inputs and does not ask for them. Password slots can be relayed the same way, but then the node learns the passphrase. Give admins age slots.

## KMS v2

- Status returns healthz `ok` and the active key ID only while the active key is loaded. Otherwise healthz says why, and the key ID is empty.
- Encrypt seals with the active key. The AAD is `kanebitsu-kms-v2`, the cluster name and the key ID, joined by NUL bytes.
- Decrypt picks the key by the request's key ID. Loaded staged, active and retiring keys open directly. Archived keys open through their unarchived copy. An unknown key ID fails with NotFound. A known key that is not loaded fails with Unavailable.

The plugin checks every connection to the KMS socket with SO_PEERCRED and closes it unless the peer UID is in `kmsAllowUIDs`. The socket file is mode 0600 when the list holds only UID 0. With any other UID in the list it is 0666, and the SO_PEERCRED check alone decides.

## Admin API

| Request | Unix socket | mTLS, CN in adminNames | mTLS, CN in peerNames |
|---|---|---|---|
| GET /v1/status | yes | yes | no |
| POST /v1/unlock | yes | yes | no |
| GET /v1/chain | yes | yes | yes |
| POST /v1/chain | yes | yes | yes |
| GET /v1/node-info | yes | yes | no |
| POST /v1/propose | yes | yes | no |

The unix socket is mode 0600 and belongs to the plugin's user. Its SO_PEERCRED check admits UID 0 and the plugin's own UID. The systemd unit runs the plugin as root, so both are 0. A plugin that runs as an ordinary user, as in the end-to-end tests, takes admin requests from that user and from root. Over mTLS the client certificate must be ML-DSA and chain to `tls.ca`, and its common name decides access. Errors come back as plain text with an HTTP status code.

### Chain pushes

`POST /v1/chain` takes `api.ChainPush`. The records can be the whole chain or any run of records that starts at or before the next generation. Records that overlap the stored chain must match it byte for byte, and the result must verify from record 1. When the newest record archives a key, or wraps an archived key again, the plugin opens the archive blob with the key named in `wrappedBy` before it takes the push. If that key is loaded here and the blob does not open, or opens to a key that fails its check value, the push gets 400 and the plugin stores nothing, so the generation store does not move either. A node without the wrapping key loaded cannot check the blob. It logs that at info and takes the push. The plugin then stores the chain with a temp file, fsync and rename, moves the generation store after that, and forwards the whole chain to every peer. It retries a failed forward with backoff for up to 10 minutes. Last, it acts on the newest record. It loads newly staged keys, switches the active key, keeps retiring keys for decrypt, unarchives archived keys and wipes dropped keys. The response is `api.Status`.

| Push | Answer |
|---|---|
| Adds records and verifies | 200, stored and forwarded |
| Adds nothing, on a node with a verified chain | 200, not forwarded, so peer pushes stop after one round |
| Adds nothing to a stored chain that did not verify | checked like a push that adds records |
| Differs from the stored chain, or leaves a gap | 409 |
| Older than the generation store | 409 |
| Does not verify, or names another cluster | 400 |
| Archives a key with a blob that its loaded wrapping key does not open | 400 |

The active key changes only when a record says so. If the new active key is not loaded on a node, that node reports unhealthy until the key loads. So activate in two steps. Stage the key, check that every master has it loaded, and only then activate it.

### Proposals

`POST /v1/propose` returns the next record unsigned and stores nothing. The record has the next generation, its parent is the hash of the newest record, and it passes `keyring.ValidateRecord`.

| Action | Rules |
|---|---|
| init | Only on an empty chain. Needs `policy` and `signers`. The record holds this node and one active key. On a node with a TPM the node entry carries the TPM public keys. On a node without one it carries only the name, and the policy needs slots that open without a TPM, such as password and age. A TPM that is there but fails gives 503. |
| stage | Makes a new key under `policy`. Each password leaf takes its passphrase from `passphrases[NAME]`. |
| activate | The key must be staged or retiring, and loaded on this node. The old active key becomes retiring. |
| retire | Staged keys only. To retire the active key, activate another one. |
| archive | The key must not be active, and both it and the active key must be loaded here. You can archive an archived key again under the current active key, which frees the old wrapping key to be dropped. |
| drop | Refused for the active key and for any key that still wraps an archived key. |
| add-slot | The key must be loaded here. `parentNode` defaults to `r`. |
| remove-slot | Refused when the group would keep fewer children than its threshold. Other node IDs stay as they are. |
| add-node | Adds `node` to the node list and nothing else. Add its TPM slots with add-slot. |
| remove-node | Removes the node named in `node.name`. |
| set-signers | Replaces the signer set. |

A proposal checks its policy or slot expression before it wraps anything. A leaf the keyring refuses, for example an azurekv key ID without the version, `https://VAULT.vault.azure.net/keys/NAME`, fails the proposal with 400 and names the expected form. An azurekv slot has to name a version because unwrap must reach the key version that wrapped. An `age:` leaf with an X25519 recipient, `age1...` without a plugin name, fails the same way, because new age slots take only `age1pq1` and plugin recipients. Age slots already in the record still open.

## Config

The plugin reads `/etc/kanebitsu/kms.yaml`. `deploy/kms/kms.yaml` is a sample. Unknown keys are an error.

| Key | Default | Meaning |
|---|---|---|
| cluster | required | Cluster name. The chain must carry the same one. |
| node | required | This node's name |
| stateDir | /var/lib/kanebitsu | chain.json, the generation file and the TPM key blobs |
| kmsSocket | /var/run/kmsplugin/kanebitsu.sock | KMS v2 socket |
| kmsAllowUIDs | [0] | UIDs allowed on the KMS socket |
| adminSocket | /run/kanebitsu/admin.sock | Admin socket |
| peerListen | off | host:port for the mTLS admin and peer API |
| tls.cert, tls.key, tls.ca | none | ML-DSA certificate and key for peerListen and for peer pushes and pulls, and a file with the ML-DSA CAs that sign peer and admin certificates, the master CA and the admin CA. The certificate needs both serverAuth and clientAuth, because the plugin uses it on its listener and as a client. See the TLS section. |
| peers | none | URLs of the other masters, such as https://m2.example:7443 |
| adminNames | none | Certificate CNs allowed on every endpoint |
| peerNames | none | Certificate CNs allowed to read and push the chain |
| bootstrapSigners | required | Signer set that verifies record 1. Build it from `mldsa` keys where you can. The plugin does not start when a key does not parse under its type and `alg`, or when two entries share a public key. |
| unlockOrder | [tpm, awskms, tang, age, password] | See the unlock order section |
| tpm.device | /dev/tpmrm0 | TPM device |
| tpm.pcrs | none | PCRs bound to the TPM keys |
| tpm.nvIndex | none | NV counter index, required with tpm-nv |
| awskms.region | SDK default | AWS region |
| gcpkms | off | The section's presence turns on gcpkms. `credentialsFile` sets GOOGLE_APPLICATION_CREDENTIALS. |
| azurekv | off | The section's presence turns on azurekv. `tenantId`, `clientId` and `federatedTokenFile` set AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_FEDERATED_TOKEN_FILE. |
| tang.wait | 11m | How long a tang unlock waits for approval. Set it longer than the webhook's `hold`, 10m by default, so the webhook answers before the plugin gives up. |
| tang.caFile | system roots | CA file for HTTPS tang servers that have no `tang.servers` entry. Those servers then need ML-DSA certificates. |
| tang.servers | none | TLS settings per webhook or Tang server. See below. |
| generationStore | file | `file` keeps it in stateDir/generation. `tpm-nv` keeps it in the TPM NV counter. |

Write `gcpkms: {}` to turn gcpkms on with Application Default Credentials as they already are. Leave a cloud section out on nodes without credentials for that cloud, because its client fails to start without them.

Flags are `--config`, default `/etc/kanebitsu/kms.yaml`, and `--log-level`, one of debug, info, warn or error. `--version` prints the version and exits.

### TLS

The plugin's own links go through `github.com/patrickdk77/kanebitsu/pqtls`. Those are peer and admin mTLS on `peerListen` and the chain pushes and pulls between peers. They speak TLS 1.3 only, with X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 as the only key exchanges. They also refuse a peer whose certificate or chain holds a key other than ML-DSA, so the CAs, every node certificate and every admin certificate must be ML-DSA. An ECDSA client certificate fails the handshake even when the right CA signed it.

Make the certificates with the CLI:

```
kanebitsu pki ca --cn "prod-east master CA" --out ~/master-ca
kanebitsu pki ca --cn "prod-east admin CA" --out ~/admin-ca
kanebitsu pki issue --ca ~/master-ca --cn m1 --dns m1.example --server --client --out m1
kanebitsu pki issue --ca ~/admin-ca --cn alice --client --out alice
cat ~/master-ca/ca.crt ~/admin-ca/ca.crt > m1/ca.crt
```

`pki issue` writes tls.crt, tls.key and a copy of ca.crt into the `--out` directory. That copy holds only the CA that signed the certificate. `tls.ca` needs the master CA and the admin CA, so the last command replaces m1's copy with both. Then copy `m1/` to /etc/kanebitsu/tls on the master. A node certificate needs both `--server` and `--client`. Its common name goes in `peerNames` on the other masters, and an admin's common name goes in `adminNames`. Keep both CA keys off the masters, because anyone holding either one can mint an admin certificate. [cli.md](cli.md#one-ca-per-role) says which CA goes in which trust file, the webhook's included. The plugin loads its certificates at start, so restart it after you renew them.

Tang is different, because a stock Tang server is not ours. Every HTTPS tang link is TLS 1.3 with the hybrid groups above, and what the client checks on the server depends on `tang.servers`. Each entry holds the settings for one server:

```yaml
tang:
  servers:
    - url: https://unlock.example:8443
      ca: /etc/kanebitsu/tls/webhook-ca.crt
      serverCertSHA256: 3f1c...e9
      cert: /etc/kanebitsu/tls/tls.crt
      key: /etc/kanebitsu/tls/tls.key
```

| Field | Meaning |
|---|---|
| url | The server. Entries match a tang slot's URL by scheme, host and port, so the path does not matter. A host may appear once. |
| ca | PEM file of CAs. The server's chain must verify against it, host name included. |
| serverCertSHA256 | SHA-256 of the server leaf certificate's DER, as 64 hex characters. It takes the value as `openssl x509 -noout -fingerprint -sha256` prints it, with or without the `sha256 Fingerprint=` prefix, in upper or lower case, with colons, spaces or nothing between the bytes. The client then accepts exactly that leaf, whatever its chain, and still checks its dates. |
| cert, key | ML-DSA client certificate and key for mTLS. Set both or neither. |

With `ca` or `serverCertSHA256`, the server's certificate and chain must be ML-DSA, because you control those certificates. With both, both checks must pass. A server with no entry, or an entry with neither, is checked against the system roots and may have a classical certificate. That covers a stock Tang server behind a public certificate. With `tang.caFile` set, the plugin checks a server with no entry against that file instead, under the same rule as `ca`, so its certificate and chain must be ML-DSA. An entry with neither `ca` nor `serverCertSHA256` still uses the system roots. The plugin checks every entry at start: the URL must be http or https with a host, the pin must be 64 hex characters, cert and key must come together, and every named file must exist. An `http://` entry may not carry TLS settings. Client certificates belong to the machine, so they live here and never in slot params or the keyring.

A classical slot, one with `attest=none` and no `kem`, can reach a stock Tang server two ways:

- Plain `http://`. The McCallum-Relyea blinding protects the exchange, and no TLS is involved.
- `https://` through a server or proxy that does the hybrid key exchange.

A hybrid slot refuses `http://`, because the webhook returns its ML-KEM secret over TLS.

## Running it

1. Install the binary as /usr/local/bin/kanebitsu-kms and `deploy/kms/kanebitsu-kms.service` as /etc/systemd/system/kanebitsu-kms.service.
2. Write /etc/kanebitsu/kms.yaml.
3. Run `systemctl enable --now kanebitsu-kms`.
4. Create the first record with `kanebitsu init` against one master. Add the other masters with `kanebitsu node add` and their TPM slots with `kanebitsu slot add`. Every push reaches the other masters through the peers.
5. The plugin wipes the key it made for the init proposal. If the first key has no `tpm` slot for this node, run `kanebitsu unlock` once the record is pushed. Go on when `kanebitsu status` shows the active key loaded.
6. Copy `deploy/kms/encryption-config.yaml` to /etc/kubernetes/enc/encryption-config.yaml. Merge `deploy/kms/kube-apiserver-patch.yaml` into /etc/kubernetes/manifests/kube-apiserver.yaml. The provider name is `kanebitsu`.

Keep this order. Until the active key is loaded, the apiserver answers every Secret write with `Internal error occurred: got unexpected nil transformer`, and `/readyz` fails on `kms-providers` while `/livez` passes. On a new kubeadm cluster with the ClusterConfiguration below, finish steps 4 and 5 before `kubeadm init`, or its bootstrap-token phase fails after a minute of retries.

The unit runs the plugin as root with `LimitCORE=0` and `LimitMEMLOCK=infinity`, which is why the plugin is a systemd service and not a static pod. It starts before kubelet, so the socket exists when the apiserver pod comes up. `RuntimeDirectoryPreserve=yes` keeps /run/kmsplugin across plugin restarts. The apiserver pod bind-mounts that directory, and if systemd deleted and recreated it, the pod would keep seeing the old empty one. `ProtectSystem=strict` lets the plugin write only to its state and runtime directories, so add `ReadWritePaths=` if you move stateDir or the sockets. `ProtectHome=read-only` keeps /root/.aws readable for the AWS default credential chain.

kubeadm rewrites the static pod manifest on upgrade. On kubeadm clusters put the flag and volumes in ClusterConfiguration instead:

```yaml
apiServer:
  extraArgs:
    - name: encryption-provider-config
      value: /etc/kubernetes/enc/encryption-config.yaml
  extraVolumes:
    - name: kanebitsu-kms
      hostPath: /var/run/kmsplugin
      mountPath: /var/run/kmsplugin
      pathType: DirectoryOrCreate
    - name: encryption-config
      hostPath: /etc/kubernetes/enc
      mountPath: /etc/kubernetes/enc
      readOnly: true
      pathType: DirectoryOrCreate
```

## When the stored chain does not verify

The plugin logs `stored chain does not verify` and runs with no keys. Until a valid chain arrives, `GET /v1/chain` answers with an empty chain, so peers and the CLI never take the chain this node refused, and a push of that chain gets the same answer as any push that does not verify. If a peer has a newer chain that extends the stored one, a restart pulls it. If the stored chain is damaged, move chain.json out of stateDir and restart. The plugin then adopts the peers' chain, provided it is not older than the generation store.
