# Architecture

kanebitsu has two parts that share libraries and nothing else. The node agent delivers cloud secrets to pods, and the KMS plugin encrypts etcd. This page covers how the pieces talk, what the keyring holds, how a policy opens the root key, how keys rotate, and when the node agent goes back to the cloud. The component docs have the config keys and command details.

## Components

| Piece | What it does | Part | Runs on |
|---|---|---|---|
| `kanebitsu-kms` | KMS v2 plugin and admin API | etcd encryption | every control-plane node, as a systemd service |
| `kanebitsu-webhook` | Tang server with TPM attestation, signed approvals and relayed admin inputs | etcd encryption | its own host |
| `kanebitsu` | admin CLI | etcd encryption, plus certificates for both | admin machines |
| `kanebitsu-node` | CSI node plugin with fanotify | secret delivery | every node, as a DaemonSet |
| `keyring` | records, chain checks, policy parsing, threshold sharing, sealing | etcd encryption | inside the plugin, the webhook and the CLI |
| `slots/tpm` | TPM slot, quotes and their verifier, NV generation store | etcd encryption | inside the plugin and the webhook |
| `slots/soft` | awskms, gcpkms, azurekv, age and password slots, record signers | etcd encryption | inside the plugin and the CLI |
| `nodeagent/source` | value map, cloud clients, peer sharing | secret delivery | inside `kanebitsu-node` |
| `pqtls` | TLS 1.3 configs with hybrid key exchange and ML-DSA certificates | both | every kanebitsu TLS link |
| `api` | shared types | both | everywhere |

## TLS

Every TLS link between two kanebitsu components goes through `pqtls`. It allows TLS 1.3 only, limits key exchange to X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024, and requires an ML-DSA key on every certificate in the peer's chain, client certificates included. `kanebitsu pki ca` and `kanebitsu pki issue` make ML-DSA-65 certificates.

A webhook client is the one exception. The plugin's tang slot and the CLI keep settings per webhook, matched by scheme, host and port, and check the server in one of four ways.

| Settings | Server check | Server certificate |
|---|---|---|
| `ca` | chain and host name against the CA file | ML-DSA, chain included |
| `serverCertSHA256` | the leaf's DER hashes to the pin, and the leaf's dates are current | ML-DSA |
| both | both checks | ML-DSA, chain included |
| neither | chain and host name against the system roots | any key type |

The key exchange stays hybrid in all four. The plugin's `tang.caFile` covers HTTPS tang servers that have no `tang.servers` entry, under the `ca` rule. Links to clouds, etcd and the Kubernetes API keep Go's default TLS. [security.md](security.md#webhook-tls) covers what each mode protects and which CA to use for which role.

## etcd encryption

### Links

| From | To | Over | For |
|---|---|---|---|
| kube-apiserver | plugin | KMS v2 gRPC on a unix socket. The plugin checks the caller's UID with SO_PEERCRED against `kmsAllowUIDs`. | Status, Encrypt, Decrypt |
| plugin | other plugins | HTTPS with pqtls mutual TLS. The client's certificate CN must be in `peerNames`. | pulling the chain at start, pushing it on change |
| CLI | plugin | the root-only admin socket, or pqtls mutual TLS with a CN in `adminNames` | status, proposals, chain pushes, operator unlock input, node info |
| plugin, through a tang slot | webhook | HTTPS with the hybrid exchanges. The server is checked by its `tang.servers` entry or `tang.caFile`, as under TLS above. A client certificate goes with it only when the entry sets one. | challenge nonce, ML-KEM key, Tang advertisement and recovery, relayed admin inputs in the answer |
| webhook | plugins | pqtls mutual TLS with a CN in `peerNames` | reading the chain |
| CLI | webhook | HTTPS with the hybrid exchanges, the server checked by the `webhook` settings. The CLI presents `webhook.cert`, or its admin certificate on `pending` and `approve`. | listing pending unlocks, posting signed approvals and sealed admin inputs |
| plugin | TPM | `/dev/tpmrm0` | RSA decrypt, unseal, quotes, the NV counter |
| plugin | AWS KMS, Cloud KMS, Key Vault | each cloud SDK with Go's default TLS | wrapping and unwrapping cloud slots |
| CLI | kube-apiserver and etcd | Go's default TLS | `rewrite` and `scan-etcd` |

Nothing polls. Plugins pull chains from their peers at start and push when something changes. The webhook reads the chain at start, and again for an attested recovery request or an approval when its verified record is 30 seconds old or more, or when the request fails the check against that record.

### The keyring record

A record is the JSON of the whole keyring state.

| Field | Holds |
|---|---|
| `format` | always 1 |
| `cluster` | the cluster name, which never changes along a chain |
| `generation` | 1 for the first record and one more for each record after it |
| `parent` | lowercase hex SHA-256 of the previous record's body, empty on record 1 |
| `signers` | the signer set, a threshold and a list of public keys |
| `nodes` | the approved control-plane nodes, each with its TPM's public keys: `tpmWrapPub` to wrap to, `tpmAkPub` to check quotes and `tpmKemPub` for ML-KEM |
| `keys` | the key entries |

A key entry has an ID, a state, a check value, and either a policy tree or an archive blob. A signed record stores the exact bytes that were signed next to the signatures. Nobody re-encodes a record before checking it, so `kanebitsu record show` prints the byte string that admins sign.

### The chain

The chain is every signed record from 1 to the newest. `keyring.VerifyChain` walks it forward.

1. Record 1 needs valid signatures from a threshold of the bootstrap signers in the verifier's own config.
2. Record n needs generation n, a parent hash that matches record n-1, the same cluster, and valid signatures from a threshold of distinct signers in record n-1's signer set.
3. Each record must also hold together on its own. It has at most one active key, a policy on every live key, an archive blob only on archived keys, and no two signer entries with one public key.
4. The newest generation goes to the generation store. If the store already holds a larger number, the chain is a rollback and verification fails.

Rule 2 is how the signer set rotates. A record that names a new set still needs the old set's signatures, and the record after it needs the new set's.

Each plugin keeps the full chain in `stateDir/chain.json` and replaces it through a temp file, fsync and rename. It adopts a pushed chain, or a peer's chain at start, only if that chain matches the stored one byte for byte where they overlap and verifies from record 1. The webhook reads the chain from a file or from the masters and keeps a generation file of its own, which holds the newest verified generation and that record's SHA-256. It refuses a chain for another cluster, an older chain and a chain whose record at the stored generation has another hash.

### Changing the keyring

Masters propose and admins sign.

1. The CLI asks a master for a proposal. The master builds the next record, with generation n+1 and the parent hash, and stores nothing. For `stage` it also generates the new K and wraps every slot, so the passphrases for new password slots travel with the proposal.
2. The CLI verifies the chain against `bootstrapSigners` and its generation file, checks that the record extends the chain and makes only the change the command asked for, then signs it. With a threshold above 1 it writes the record to a file with `--out`, and the other admins add their signatures with `kanebitsu record sign`.
3. `kanebitsu record push` sends the chain with the new record appended. The master verifies and stores it, forwards it to every peer, and retries a failed forward for up to 10 minutes.
4. Each master then acts on the newest record. It loads newly staged keys, switches the active key if it has that key loaded, keeps retiring keys for decrypt, opens archived keys through their archive, and wipes dropped keys.

The proposal actions are `init`, `stage`, `activate`, `retire`, `archive`, `drop`, `add-slot`, `remove-slot`, `add-node`, `remove-node` and `set-signers`. [kmsplugin.md](kmsplugin.md) has the rules for each.

### Keys

A key ID is the letter k, the UTC date as YYYYMMDD, a dash and 8 random hex digits, for example `k20261221-3fa9c1d2`.

| State | Encrypts | Decrypts | Carries |
|---|---|---|---|
| staged | no | yes, once loaded | a policy |
| active | yes | yes | a policy |
| retiring | no | yes | a policy |
| archived | no | yes, through its archive | an archive blob sealed under a newer key |

- The check value is `HMAC-SHA256(K, "kanebitsu check v1\x00" + ID)`. Unlock compares it before K is used, so a bad share fails the unlock instead of producing a wrong key.
- Seal and open use AES-256-GCM with a key from `HKDF-SHA256(K, info="kanebitsu seal v1")` and a random 12-byte nonce. The plugin's Encrypt binds the AAD `kanebitsu-kms-v2`, the cluster name and the key ID.
- Archiving seals the old K under the active key with `HKDF-SHA256(K_active, info="kanebitsu archive v1")` and the cluster and old key ID as AAD. `wrappedBy` names the active key.

kube-apiserver stores the key ID with every object it encrypts. Decrypt picks the key by that ID, which is how objects under a retiring or archived key keep reading after a rotation.

### Policy tree

```
policy := group | leaf
group  := INT "of" "[" policy { "," policy } "]"
leaf   := TYPE ":" VALUE
```

A group needs `1 <= t <= children`. The root node is `r`, its children are `r.0`, `r.1` and so on, and the numbers never change. Removing a child leaves a gap. The group keeps the next free number in `nextIndex`, so a new child never reuses a number or a removed child's share. A group without `nextIndex` falls back to one more than the highest number in it. Slot IDs are `tpm-<node>`, `password-<name>` and `<type>-<n>` for the rest.

| Slot | Wraps with | Opens with | Opens by itself |
|---|---|---|---|
| `tpm:NODE` | RSA-OAEP to the node's TPM key, plus ML-KEM-768 when the node has a `tpmKemPub` | that node's TPM, with the PCR values it was bound to | yes, on that node |
| `tang:URL` | the Tang exchange with the webhook or a stock Tang server, plus ML-KEM-768 when the slot pins `kem` | the webhook's answer, after attestation and approval | yes, and it waits for approval |
| `awskms:ARN` | KMS Encrypt with the cluster, key and slot as encryption context | `kms:Decrypt` | yes |
| `gcpkms:NAME` | Cloud KMS Encrypt with the slot AAD | the decrypter role | if listed in `unlockOrder` |
| `azurekv:ID` | Managed HSM A256GCM, or Key Vault RSA-OAEP-256 | Key Vault or Managed HSM permissions | if listed in `unlockOrder` |
| `age:RECIPIENT` | age, to an `age1pq1` post-quantum or a plugin recipient. New slots refuse X25519 recipients | an admin's identity, on the admin's machine | no |
| `password:NAME` | Argon2id and AES-256-GCM | the passphrase, typed by an admin | no |

Every slot binds its ciphertext to the cluster name, the key ID and the slot ID, so a wrapped share copied into another slot, key or cluster does not open. The master that handles a proposal does the wrapping. A tpm wrap needs only the public keys in the record, so any master can wrap for any node.

### Threshold sharing

- Shares are scalars of the edwards25519 field from `go.dedis.ch/kyber/v4`. That field is about 2^252, too small for 32 arbitrary bytes. So the root holds a random field element s, and K is `HKDF-SHA256(s, info="kanebitsu root v1")`.
- Each group splits its secret with Shamir sharing. A child gets the share at its own index, the last number of its node ID. Under a 1-of group every child gets the group secret itself.
- A leaf wraps its 32-byte share. A child group uses its share as its own group secret.
- A group's polynomial comes from a stream seeded with HKDF-SHA256 of the group secret and the group's node ID. Once K is open, the plugin can compute a share for a new child of any group, even a group the unlock never touched, and the slots already there stay as they are. [security.md](security.md#threshold-sharing) covers what that design gives up.

Unlock walks the tree and tries a group's children in stored order. It stops once t of them open. A failing leaf counts as one failed child, and a group with fewer than t successes fails as a whole, so its parent moves on to the next child. If t shares open but rebuild a polynomial that differs from the derived one, the group fails too. That catches a wrong age secret. Age and password leaves without operator input come back as pending, with their wrapped bytes, so an admin can open an age slot on their own machine.

### Unlocking on a master

`unlockOrder` lists the slot types a master may unlock with, in order. The default is `[tpm, awskms, tang, age, password]`. The plugin tries each key in passes. Pass 1 may use only the first type, pass 2 the first two, and so on, and a pass runs only when its new type appears in the key's policy. A key that the node's TPM opens alone therefore never calls AWS and never sends the webhook a request. The plugin can still wrap slots of a type that is missing from the list, but never unlocks with one.

Any slot error counts as that slot failing, whether the cloud is down, the call was denied or the key is gone. `GET /v1/status` shows each failed slot with its error, and nothing retries on a timer. An admin can retry a key through the unlock call with an empty slot ID once an outage ends.

Operator input goes through `kanebitsu unlock`, or through the webhook, as "Relayed admin inputs" below describes. `kanebitsu unlock` first verifies each master's chain and takes every age slot's wrapped secret from the verified record, never from the master's status. A password slot prompts without echo. An age slot is decrypted on the admin's machine with their identity files, and the CLI sends the share, never the identity. The plugin keeps operator input per key in locked memory until the key opens, so two admins can fill a 2-of-3 age group one after the other. Each master unlocks its own copy of K, and `kanebitsu unlock` walks every configured master.

While a key is locked, the plugin keeps every secret a slot returned for it, in locked memory. A later pass, an operator retry or a retry after relayed input uses the kept secret and does not ask that slot's backend again, so one webhook approval is enough even when the age share arrives afterwards. A kept secret counts only while its slot in the record keeps the same type, params and wrapped bytes. The plugin wipes the kept secrets when the key opens, when its check value changes, when it leaves the record and when the plugin stops.

The plugin logs every unlock at info level with the key ID and the slot IDs it used, and adds a warn line when a key opened without any `tpm` slot.

### A tang unlock

1. The tang slot fetches a nonce from the webhook's `/v1/challenge`. A nonce is single use and expires after 2 minutes.
2. It builds the Tang recovery request, a blinded P-521 point, and the unlock context with the cluster, node, key ID and slot ID. When the key has pending age or password slots of types in `unlockOrder` and the node has a TPM, the context lists their IDs in `operator`. The context goes base64 encoded in `X-Kanebitsu-Unlock`.
3. The node's TPM quotes `SHA-256(nonce || unlock header || request body)` with its attestation key. The quote goes in `X-Kanebitsu-Attestation`.
4. A hybrid slot also encapsulates to the webhook's ML-KEM-768 key, which the slot pins by SHA-256 in its `kem` param, and sends the ciphertext in `X-Kanebitsu-KEM`.
5. The webhook checks the nonce's HMAC and expiry and that no attested request used it, then checks the cluster against the newest verified record, that the node is in that record, the quote against the node's `tpmAkPub`, and any `expectedPCRs`. Any failure gets 403. A node that attested one key or slot and names another fails here, because the quote covers the exact header. The nonce counts as used once the request passes these checks.
6. With `approval: auto` the webhook answers at once. With `approval: manual` it creates a pending entry, runs the notify command and holds the request for up to `hold`. Admins sign approvals with `kanebitsu webhook approve`, and may add sealed inputs for the `operator` slots. Each signed approval names the entry's cluster and request hash. When a threshold of distinct signers from the newest record's signer set has signed, the webhook answers. A denial gets 403, and running out of time gets 503.
7. After approval, and never before, the webhook decapsulates the ML-KEM ciphertext and returns the shared secret in the response's `X-Kanebitsu-KEM` header.
8. The slot unblinds the Tang answer, runs it and the ML-KEM secret through `HKDF-SHA256(tang_key || mlkem_shared, info="kanebitsu tang hybrid v2")`, and opens its share.

A classical slot has no `kem` and skips the ML-KEM steps, which is what lets it work against stock Tang. A slot with `attest=none` sends no nonce, context or quote, and the webhook accepts it only with `attest: optional`.

### Relayed admin inputs

The webhook holds the Tang exchange key, so a webhook that someone took over opens a plain tang slot without asking anyone. A policy such as `2 of [tang:URL, age:RECIPIENT]` needs an admin's age share as well. An admin can send the share to each master with `kanebitsu unlock`, or relay it through the webhook with the approval.

1. The tang slot needs `attest=tpm`, because the `operator` list travels in the attested unlock context.
2. The pending entry shows `requestHash`, the lowercase hex SHA-256 of the exact `X-Kanebitsu-Unlock` header text followed by the request body. The body holds the node's fresh blinded point, so the hash names this one request.
3. `kanebitsu webhook approve ID --identity FILE` fetches the chain and verifies it against `bootstrapSigners` from `cli.yaml`. It checks the entry's cluster, node, key, tang slot and operator slots against the verified record, and refuses a node without `tpmKemPub`.
4. For each listed age slot that its identities open, the CLI decrypts the share with `soft.AgeDecrypt`. For each password slot named with `--password-slot`, it prompts for the passphrase. It seals each share or passphrase to the node with the tpm hybrid format, the same bytes a tpm slot's wrap makes from the node's `tpmWrapPub` and `tpmKemPub`, under a slot request with the cluster, the key ID and the slot ID `relay-v1/<slot>/<requestHash>`.
5. The sealed blobs go in the approval's `inputs`, outside the signed body, so several admins sign one stored body and each adds their own. The webhook keeps the latest input per listed slot, up to 32 inputs and 64 KiB per entry, and drops inputs for slots that are not listed.
6. On approval the webhook returns the kept inputs in `X-Kanebitsu-Inputs` as base64 JSON. A denial or a timeout returns none.
7. Before `Unwrap` returns, the tang slot hands the inputs to the plugin with the request hash it computed from its own request. The plugin opens each input with its own TPM under the same slot request. An input bound to another request, node, key or slot does not open, and the plugin logs it at warn. An opened input becomes operator input for its slot, and the plugin retries the key at once with the kept tang secret, so the unlock costs the webhook one request.

The key's check value catches a wrong secret. [security.md](security.md#a-compromised-webhook) covers what the webhook, the keyring and the node each see.

### Rotation and archive

1. `kanebitsu key stage --policy EXPR`. A master generates the new key and wraps its slots. Every master loads it when the record arrives, through its own slots or with `kanebitsu unlock`.
2. `kanebitsu key activate ID`. The CLI asks every configured master first and refuses if any of them lacks the key. The new record makes the new key active and the old one retiring. Each plugin's Status then reports the new key ID, and the apiserver encrypts new writes under it.
3. `kanebitsu rewrite` reads and writes back every Secret, so the apiserver encrypts each one under the new key.
4. `kanebitsu scan-etcd --want ID` reads etcd directly and lists every object under any other key. Plaintext counts as `identity`.
5. `kanebitsu key archive OLD` seals the old K under the active key and drops its policy from the record. Objects under the old key still decrypt.
6. `kanebitsu key drop OLD` once no object and no etcd backup you keep is under that key.

A master whose active key is not loaded reports unhealthy, which is why activation waits until every master has the key. `retire` only takes staged keys, because activation already retires the old active key. `drop` refuses the active key and any key that still wraps an archived one. To free an old wrapping key, archive the archived key again under the current active key.

Removing a slot does not revoke it. The slot's share still opens the same K for anyone who kept a copy. To cut a slot off for real, stage a new key without it, activate, rewrite and archive the old key.

## Secret delivery

### Publishing a volume

1. Kubelet calls `NodePublishVolume` with the pod's name, namespace, UID, service account and a token for every audience the CSIDriver requests.
2. The agent reads the pod's ServiceAccount annotations, which name the cloud identity: the IAM role, the Google service account or the Azure client ID. A `roleArn` volume attribute overrides the IAM role, and IAM's trust policy still decides whether the pod may assume it.
3. It mounts a 4 MiB tmpfs with `nosuid,nodev,noexec` at `/var/lib/kanebitsu-node/mounts/<volume id>`.
4. It clones the staging mount with `open_tree`, sets `nosuid,nodev,noexec` on the clone with `mount_setattr`, plus read-only when the volume asks for it, and attaches the clone at the target path with `move_mount`. The host's propagated copy starts with those flags too.
5. For each secret it gets the value from the secret source, writes the file in the staging directory with the volume's file mode and the pod's fsGroup, keeps a read-write descriptor on it, and adds a fanotify `FAN_OPEN_PERM` mark. The files show up at the target path through the bind. Kubelet starts the pod only after `NodePublishVolume` returns, so the pod never sees the directory half filled.
6. It writes the volume's state, without tokens or values, to `/var/lib/kanebitsu-node/volumes/<volume id>.json`.

Kubelet republishes before the tokens expire, and a republish only swaps the tokens. Unpublish removes the marks through the descriptors, closes them, unmounts both mounts and removes the directories. When a pod's last volume goes away, the secret source drops that pod's cloud credentials.

### When the agent goes back to the cloud

Every open of a marked file waits for the agent, and the agent always allows it. Before it answers, it sorts the open:

1. The first open after the agent wrote the file is the app starting. It goes through as is.
2. An open less than 1 second after the last open the agent served belongs to the same reload. It goes through as is. Opens inside the window do not extend it.
3. Anything else is a reload. The agent raises the file's attempt count and asks the secret source, with a 15 second limit. If the value changed, it truncates the file and writes the new value through its own descriptor before the open goes through, and resets the attempt count to 0.

Opens of one file go through these rules one at a time, and different files go in parallel. A reload that fails or runs out of time still lets the open through with the old value.

The secret source answers a reload with these rules, in order:

1. A pinned version never changes. Return the file's value.
2. If the shared map holds a different value than the file and the pod's identity has a live allow decision, return the map's value. A peer already saw the new version. Without a live decision, the agent first fetches the secret as the pod, which records a decision, and returns the newest value. If that fetch fails, the reload fails and the app keeps its old file.
3. If the attempt count is 0 or 1, return the file's value.
4. If any agent confirmed the secret with the cloud after the app's previous read, return the file's value.
5. If the secret's check limit has not run out and no AWS rotation is pending, return the file's value.
6. Otherwise check the cloud. One check per secret runs on a node at a time, with the credentials of the pod that started it, and reloads of that secret that arrive meanwhile wait for it. A waiter takes a new version from the check only while its own identity has a live allow decision. Otherwise it fetches the secret as its pod first, as in rule 2. If the check fails, only the waiters with the starter's decision key get the error, and the others go through these rules again with their own credentials.
   - A new current version gets fetched, stored, sent to every peer and returned. The check limit moves to now plus `CheckInterval`, 1 minute by default.
   - An AWS version with `AWSPENDING` but not `AWSCURRENT` means a rotation is under way. The agent marks the secret pending, which turns rule 5 off until the rotation finishes, and returns the file's value.
   - Otherwise the agent records the confirmation, moves the check limit, tells every peer and returns the file's value.

An example. An app reads its database password at start, and the agent lets the open through. A week later the password rotates in AWS and the app's next login fails, so it reopens the file. That is attempt 1. If a peer already fetched the new version, the app gets it now. If not, it gets the same value back, its login fails again, and it reopens the file a second time. Attempt 2 checks AWS, unless another agent did so after the app's previous read or within the last minute. AWS reports a new `AWSCURRENT` version. The agent fetches it, rewrites the file before the open goes through, and sends the value to every peer, where other pods' first reopen picks it up.

### Sharing between nodes

Each agent holds a map from secret to an entry: the value, the cloud's version ID, `observedAt`, `confirmedAt`, the pending flag and `limitUntil`. Values stay in memory, locked when `mlockall` succeeds. The map key is the provider, the region for AWS, and the secret ID.

An allow decision says that one cloud identity read one secret successfully at a given time. Its key is the provider, namespace, service account, cloud identity and secret, plus the pod UID with `-per-pod-allow`. A decision lasts `AllowTTL`, 5 minutes by default. `Mount` returns the map's value without a cloud call when a live decision and a value both exist. Otherwise it exchanges the pod's token for cloud credentials, fetches the secret as the pod, stores the value, records the decision and sends both to every peer.

A mount or a reload's proof fetch that arrives while a fetch with the same decision key runs on that node waits for it and takes its result. A rollout of many pods with one identity on one node costs one token exchange and one fetch per cold secret.

Peers are the endpoints of a headless Service, found through an EndpointSlice watch. The agent skips its own endpoint and terminating ones. They talk HTTPS with pqtls mutual TLS. A peer's certificate must chain to the configured CA for both serverAuth and clientAuth, list both usages itself, and carry a common name from `-peer-names`, `kanebitsu-node` by default.

| Endpoint | Carries |
|---|---|
| `GET /v1/snapshot` | every entry, values included, and every live decision |
| `POST /v1/update` | entries, confirmations and decisions |

Every local change goes to every other peer at once, in parallel, with a `PeerTimeout` deadline of 2 seconds by default. A failed send gets logged and dropped. At start an agent copies the snapshot from the first peer that answers, trying ready endpoints first.

Updates merge the same way on every node, in any order. The value with the newer `observedAt` wins. `confirmedAt` and `limitUntil` take the later time. `pending` comes from whichever side has the newer `confirmedAt`. A decision keeps its later time, and a decision stamped in the future is cut back to the receiver's clock.

With the defaults, a secret that apps keep reloading costs about one version check a minute across the whole cluster, plus a proof fetch whenever an identity without a live decision picks up a peer's value. Two nodes can still check at the same moment when the limit runs out, and a pending AWS rotation lifts the limit until it ends.

### Restarts

The agent reads its volume state files at start, opens each secret file again through the staging directory and marks it again. It keeps no record of earlier opens, so the first open of each file counts as a reload with attempt 1, which the secret source answers from memory. Until kubelet republishes a volume with fresh tokens, a reload that needs the cloud fails and the app reads the old value. If a staging tmpfs is gone, after a reboot for example, the agent drops that volume's state and kubelet's next publish starts it from scratch.

While the agent is down, the kernel drops its marks and lets every waiting open through. The files stay readable and stop refreshing until the agent is back.
