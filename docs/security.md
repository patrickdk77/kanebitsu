# Security model

This page says what each part of kanebitsu protects, what it leaves open, and the rules that keep it working. [architecture.md](architecture.md) explains the mechanisms it refers to.

## Secret delivery, the node agent

### What it protects

- Secret values never become Kubernetes Secrets. Users who can read Secrets through the API see none of them, and neither do etcd, etcd snapshots or etcd backups.
- The agent keeps values in memory and on a tmpfs, never on disk. It locks its memory with `mlockall` when it has CAP_IPC_LOCK, which the privileged DaemonSet has. The per-volume state files hold no tokens and no values.
- Each fetch runs as the pod. The agent trades the pod's own service account token for cloud credentials, so the cloud's IAM decides which secrets a pod may read. The node's own credentials never stand in for a pod.
- A pod gets a value from the shared map only while its own identity holds a live allow decision, at mount and at reload.
- Root owns the files, the group is the pod's fsGroup, and the default mode is 0440. On the node, the agent mounts the tmpfs and the pod's volume target with `nosuid,nodev,noexec`. Inside the pod the mount shows `ro` alone, because the container runtime's own bind into the container drops the other three flags. A read-only volume is read-only from the moment it lands, the host's propagated copy included.
- Peer traffic, which carries secret values, runs over TLS 1.3 with a hybrid ML-KEM key exchange and ML-DSA certificates. Only a certificate with a peer name and both key usages counts as a peer.
- The agent marks and unmarks each secret file through the descriptor it holds open, never by path, so a root pod with a writable volume cannot swap in a symlink and get a mark onto a host file. On restart it reopens the files with `O_NOFOLLOW` and `O_NONBLOCK`, skips anything that is no longer a regular file, and gives each file 2 seconds, so a FIFO left in a volume cannot keep the CSI socket down.
- AWS looks up a secret name in the account of the calling role. The agent keys name-style AWS secrets by the account in the pod's role ARN. A pod that names a role in another account, where a secret with the same name holds other data, never shares a cached value with the pods of the first account.
- An empty audience in the CSIDriver's tokenRequests makes kubelet hand the agent a Kubernetes API token for every pod. The agent drops that token and logs an error. Delete the entry anyway.
- An agent forgets a value that no mount, reload, fetch or peer update has touched for twice `AllowTTL`, and leaves it out of snapshots from then on. A deleted pod's secret does not stay in every agent's memory for good. The sweep runs when the agent applies an update.

### What it does not protect

**Root on a node.** Root, or anyone who can run a privileged pod on the node, reads every file, the agent's memory, every pod's service account tokens and the peer certificate. The agents copy each other's snapshots and send every change to every peer, so each agent holds every value any agent has fetched. One compromised node gives up every secret the agents hold, not only the ones used on that node.

**The peer certificate and the node agents' CA.** An agent takes a peer only when its certificate chains to the agent's CA for both serverAuth and clientAuth, lists both usages itself, has an ML-DSA key and carries a common name from `-peer-names`, `kanebitsu-node` by default. The name must match exactly, and DNS names in the certificate do not count. That keeps out admin, master and webhook certificates, even ones from the same CA. A real peer certificate still opens everything. Its holder reads every value with `GET /v1/snapshot`, and it can push values that every agent adopts, because the value with the newer `observedAt` wins. The certificate sits in the `kanebitsu-node-tls` Secret and on every node. Agents cut a peer's future timestamps back to their own clock, so a peer cannot pin a value or stop version checks by stamping entries in the future.

- Give the node agents a CA that signs nothing else, and keep its key off the cluster. The name check stops a stray certificate. It does not stop someone who can issue from the CA, because they can issue one named `kanebitsu-node`.
- Limit who can read Secrets in the agent's namespace.
- If your CNI enforces NetworkPolicy, admit the peer port only from the agent pods.

An upgrade from a version without these checks breaks a peer certificate that has another common name or lacks one of the usages. Every handshake fails, and each agent works alone on its own cloud calls until you reissue the certificate with `kanebitsu pki issue --cn kanebitsu-node --server --client` or add its name to `-peer-names`.

**Revoking a pod's access.** `Mount` needs a live allow decision for the pod's identity, and so does any reload that would hand the pod a value its identity did not fetch itself. Without one, the agent first fetches the secret as the pod. That fetch records a fresh decision. If it fails, the reload fails and the app keeps reading its old file. A pod whose identity the agent cannot work out, such as an AWS pod without a role ARN, gets an error instead of the peer's value.

So a revoked identity stops getting new values once its last decision runs out. That is at most `AllowTTL`, 5 minutes by default, after the identity's last successful read anywhere in the cluster, since decisions travel between peers. What a pod already read stays in its file, and the agent cannot take it back. To cut a running pod off, delete the pod and rotate the secret.

**Pods that share an identity.** Pods with the same namespace, service account and cloud identity share allow decisions for 5 minutes. The cloud would give them all the same answer for that identity. IAM conditions beyond the identity, such as the caller's network address, only apply to the pod that actually calls the cloud. Set `-per-pod-allow` if you rely on such conditions, and every pod then proves access with its own fetch.

Shared cloud fetches keep the same boundary. A mount or a reload's proof fetch that arrives while a fetch for the same identity and secret runs on that node waits for it and takes its result. The fetch is keyed like a decision, by namespace, service account, cloud identity and secret, plus the pod UID with `-per-pod-allow`. One identity never gets a value through a fetch made for another.

Reloads of one secret on a node also share one version check, and that keeps the boundary too. A reload takes a new version from the check only while its own identity holds a live allow decision. Otherwise it makes its own proof fetch first. A check that fails fails only the reloads of the identity that started it, and the others go on with a check or a proof fetch of their own.

**A pod that names a role.** The `roleArn` volume attribute lets a pod ask for any IAM role, and the role's trust policy is the only gate. Every role used with kanebitsu needs a trust policy that checks the token's `sub` claim against `system:serviceaccount:NAMESPACE:NAME`. A policy that checks only the audience lets every pod in the cluster assume the role.

**Swap.** tmpfs pages can go to swap, and `mlockall` covers only the agent's own memory. Run nodes without swap, or with encrypted swap.

**The pod itself.** Anything that runs in the pod with the right group, or that can exec into it, reads the files.

## etcd encryption, the KMS plugin

### What it protects

- Secret values in etcd, in etcd snapshots and backups, and on the masters' disks. The apiserver encrypts each object under a DEK, the plugin seals the DEK seed with K, and neither K nor its shares touch disk unwrapped. The EncryptionConfiguration holds a socket path and no key.
- K against a stolen disk, VM image or backup of a master, as long as the policy needs something the copy does not carry, such as the node's TPM, a person approving through the webhook, or an admin's age key or passphrase. A cloud slot is only as strong as the master's cloud credentials. If those sit in a file on the master, the copy carries them too.
- K against a compromised webhook, when the policy pairs each tang slot with admin age slots. "A compromised webhook" below explains how.
- The policy against any one master. Masters propose records and cannot sign them. Changing the policy, adding a node or replacing the signers takes a threshold of admin signatures, and every master refuses a chain that does not verify or that goes backward.
- K in memory against swap and core dumps, through `mlockall`, `PR_SET_DUMPABLE 0` and the unit's `LimitCORE=0`.
- Decryption against other users on the master. Only UIDs in `kmsAllowUIDs` can use the KMS socket, and the default is root alone.

The plugin encrypts only the resources the EncryptionConfiguration lists, and the sample lists `secrets` alone. Objects written before the provider was on stay in plaintext until `kanebitsu rewrite` writes them again, and `kanebitsu scan-etcd` counts them as `identity`.

### What it does not protect

**Readers of Secrets through the API.** The apiserver decrypts for every request it authorizes. Anyone who can get or list Secrets, or create a pod that mounts one, reads the plaintext. The plugin protects etcd, not RBAC. Keep RBAC on Secrets tight and audit who reads them, as described under the operational rules below. To keep a secret away from API readers, deliver it with the node agent.

**Root on a running master.** Root on a master that has K loaded gets everything. `PR_SET_DUMPABLE 0` blocks core dumps and ptrace from ordinary users, and root holds CAP_SYS_PTRACE, so root can read K out of the plugin's memory. Root can also ask the KMS socket to decrypt any DEK, or read Secrets with the master's admin credentials. It can use the node's TPM to open that node's tpm slots for any key, and it sees every passphrase and age share an admin sends to that master, relayed ones included.

Root on one master still cannot sign a record, because no signer key lives there. It cannot weaken the policy on the other masters, approve a new node or replace the signers. After a master compromise:

1. Assume every Secret was read, and rotate the credentials they hold.
2. Stage a new key whose policy leaves out that node's TPM and uses new passphrases for its password slots. Activate it, rewrite and archive the old key.
3. Remove the node from the record, which also stops the webhook from accepting its quotes, and reinstall it before it joins again.

**A stolen whole server under a TPM-only policy.** If any branch of the policy opens with one node's TPM alone, such as `1 of [tpm:m1, tpm:m2, tpm:m3, ...]`, whoever takes the whole server takes K with it. They boot it, the plugin starts, and the TPM unwraps its slot as it does on every boot. PCR binding does not stop this, because the stolen machine boots the same firmware and the same signed boot chain. Attestation does not stop it either. The TPM is genuine, so its quote is genuine.

A TPM-only policy protects against stolen disks, backups and VM snapshots. Against theft of the whole server, pair the TPM with something the server cannot carry away:

- A webhook slot with human approval, for example `2 of [1 of [tpm:m1, tpm:m2, tpm:m3], tang:https://unlock.example/?thp=AbC&kem=XyZ&attest=tpm]` with `approval: manual`. The approvers are the defense, so they have to confirm that the node's reboot was expected before they sign. Like stock Tang, the webhook is also a network check. A server that leaves your network cannot reach a webhook that answers only inside it. The webhook runs the approval check itself, so if it can be compromised, put admin age slots next to the tang slot, as "A compromised webhook" below describes.
- A cloud slot, if you can revoke the stolen server's cloud credentials before the thief brings it online. It helps only when you notice the theft first.

**A master that proposes something else.** Before it prints or signs anything, the CLI verifies the chain the master serves against `bootstrapSigners`, checks that the chain names the `cluster` in `cli.yaml`, and checks it against its generation file. A master that serves a fork, or a chain cut off before a record that removed a signer or a node, gets refused before any admin signature lands on top of it. Then the CLI checks that a proposal extends the chain with the right generation and parent hash, and that the record changes exactly what the command implies. A compromised master that answers `key stage` with a record that also replaces the signer set gets refused, and the CLI names the extra change. The CLI never holds K, so it cannot check the wrapped secrets, only that none is empty. `record sign` runs the same check on a record from another admin, but it cannot know which change that admin meant, so read the record with `kanebitsu record show FILE` before you sign it. For a signer change it prints a fingerprint of each signer's public key and names every ID whose key changed. Compare those fingerprints with the keys you collected.

**A master that hands out another cluster's slots.** `kanebitsu unlock` verifies each master's chain the same way. It decrypts an age slot only when the verified record holds it, with the wrapped secret and params from that record, never from the master's status. A master cannot get an admin who uses one age identity in two clusters to decrypt the other cluster's share.

## A compromised webhook

The webhook holds the Tang exchange key and its ML-KEM key, and it fetches the keyring itself. Whoever takes over the webhook host can therefore open every tang slot with no approval. The attestation and approval checks run on the webhook, so they hold only while the webhook is honest. Any branch of a policy that opens with a tang slot plus things the attacker already has falls with it.

Pair the tang slot with admin key slots, for example `2 of [tang:URL, age:RECIPIENT]` or `2 of [tang:URL, 2 of [age:A, age:B, age:C]]`. The keyring stores only each admin's age recipient and the share encrypted to it. The private key stays with the admin, in an `age1pq1` identity file or on a hardware key behind an age plugin. A compromised webhook now opens the tang half and nothing more.

Admins can answer the age slots through the webhook, so they do not need to reach the masters' admin API:

1. The plugin's tang request lists the key's pending operator slots in the unlock context. The TPM quote covers that context, so the list cannot change on the way.
2. The pending entry shows `requestHash`, the SHA-256 of the exact unlock header followed by the request body. The body holds the node's fresh blinded point, so the hash names this one request.
3. `kanebitsu webhook approve ID --identity FILE` verifies the chain itself against `bootstrapSigners` in the admin's own `cli.yaml`. It never takes the webhook's word for the keyring. It checks the entry's cluster, node, key, tang slot and operator slots against the verified record.
4. The CLI decrypts each listed age slot it holds an identity for, on the admin's machine. It seals each share to the node's TPM with the tpm hybrid format, RSA-OAEP plus ML-KEM-768, using the node's public keys from the verified record. The seal binds the cluster, the key ID and the slot ID `relay-v1/<slot>/<requestHash>`.
5. The sealed blobs ride on the approval post. On approval the webhook hands them back to the node with its answer.
6. The node opens each blob with its own TPM under the same binding, using the request hash it computed from its own request. A blob sealed for another request, node, key or slot does not open, and the key's check value catches a wrong secret.

| Who | Sees | Never sees |
|---|---|---|
| the webhook | the pending entry with its cluster, node, key, slot, operator slot IDs and request hash. Also the quote, approval bodies and signatures, the sealed blobs, and the keyring chain. | an age identity, an age share in the clear, anything inside a sealed blob |
| the keyring, on every master, in every backup and on the webhook | each admin's age recipient and the share encrypted to it, and each node's public keys | a private key. Relayed blobs never enter a record. |
| the master that asked | the age share, after its TPM opens the blob. It keeps the share in locked memory until the key opens. | the admin's identity |
| the admin's machine | the identity file, the chain it verified, and each share while it seals it | the node's TPM keys |

A compromised webhook can still refuse service, drop inputs or hold them back. It can show admins a pending entry that no node sent. The CLI then seals only to a node in its own verified record, and that node opens the blob only inside the request whose hash it names, so a fake entry gains the attacker nothing. Approval signatures stop meaning anything once the webhook is compromised, because it can answer tang without them. Only the age slots still stand in its way.

Rules for the relay:

- Relaying needs `attest=tpm` on the tang slot, because the operator list travels in the attested unlock context. It also needs a node with a TPM and an ML-KEM key in the record, because the CLI seals with the hybrid format only.
- Set `bootstrapSigners` in every admin's `cli.yaml`. The CLI refuses to relay without it.
- Check that the node's unlock is expected before you relay, as you would before you approve. Against a compromised webhook and a stolen whole server, the admins who relay are the only gate left besides the TPM.
- Use age slots. `--password-slot ID` relays a password slot too, but the node then learns the passphrase, and root on that node can read it. The passphrase may also open other slots that reuse it.

## Harvest now, decrypt later

The keyring is ciphertext, and it travels. Every master stores the full chain, every backup of a master carries it, the webhook fetches it, and any certificate in `peerNames` or `adminNames` can download it. Treat it as public. An attacker who keeps a copy can wait. On the day a quantum computer breaks a classical public-key algorithm, every slot wrapped with that algorithm opens. With enough of those, K opens, and with K every etcd backup made under that key.

That has three consequences.

- The chain keeps every record, and old records keep their slots. Moving a key to post-quantum slots does not take its old classical slots out of history. Only a new key protects data written after the move. Stage a new key with post-quantum slots, activate it, rewrite and archive the old one. Data and backups under the old key stay exposed to whoever kept the old records.
- Password slots face offline guessing today, with no quantum computer at all. Each blob carries its Argon2id parameters and salt, and the AAD inputs are in the record, so a copy of the chain lets an attacker test guesses at leisure. Argon2id at t=3, m=64 MiB and p=4 slows each guess, and it does not save a weak passphrase. Use generated passphrases, seven or more random diceware words for example.
- Signatures matter later too. Records verify against public keys that sit in the chain, and someone who can later derive a classical signer's private key can sign a new record. The section on signed records covers what to do.

Traffic gets harvested as well. Links between kanebitsu components carry passphrases, age shares, the webhook's ML-KEM secrets and the node agent's secret values, and their hybrid key exchange protects them. Relayed admin inputs are sealed to the node with ML-KEM-768 on top of that. Links to other systems get whatever those systems negotiate, as listed below.

## Post-quantum design

### Every kanebitsu link

Every TLS link between two kanebitsu components goes through the `pqtls` module, which applies one rule on both ends. It allows TLS 1.3 only. The key exchange must be X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024, with no classical fallback. Every certificate in the peer's chain must hold an ML-DSA key, client certificates included, so both the session keys and the proof of identity hold up against a quantum attacker. The rule covers plugin peers and the admin API, the webhook's listener and its chain fetch from the masters, the CLI, and node agent peers. `pqtls` refuses to load an ECDSA or RSA certificate for any of them.

A webhook client that checks the server against the system roots is the one exception. The plugin's tang slot and the CLI then accept a classical server certificate, because public CAs do not issue ML-DSA certificates yet. The key exchange stays hybrid, so a recorded session stays safe. Only the proof of which server the client reached turns classical. "Webhook TLS" below says when that matters.

### What is post-quantum

| Piece | How |
|---|---|
| kanebitsu TLS links | `pqtls`, as above. `kanebitsu pki` issues ML-DSA-65 certificates. A webhook under the system roots may present a classical certificate. |
| tpm slots | Version 2 slots combine RSA-OAEP to the TPM key with ML-KEM-768. The TPM seals the ML-KEM seed as a data object under its storage key's symmetric seed, so no public-key algorithm guards it. The wrapping key is HKDF over both secrets, and opening a slot takes that node's TPM or a break of both RSA and ML-KEM. |
| tang slots with `kem` | The Tang exchange plus ML-KEM-768 to the webhook's key, pinned by its SHA-256. The webhook returns the ML-KEM secret only after attestation and approval, over the hybrid TLS link. |
| relayed admin inputs | Sealed to the node with the tpm hybrid format, RSA-OAEP plus ML-KEM-768. The CLI refuses to relay to a node without an ML-KEM key. |
| signers | `mldsa` key files, AWS KMS keys with key spec `ML_DSA_65`, and Cloud KMS keys with `PQ_SIGN_ML_DSA_44`, `_65` or `_87`. Each signs `SHA-512(namespace + "\x00" + message)` with pure ML-DSA. |
| cloud slots | awskms and gcpkms use symmetric KMS keys. azurekv on a Managed HSM AES key uses A256GCM. |
| age slots | `age1pq1` recipients combine ML-KEM-768 with X25519. New age slots refuse plain X25519 `age1` recipients. |
| password slots | Argon2id and AES-256-GCM, both symmetric. |
| the keyring itself | AES-256-GCM, HKDF-SHA256, HMAC-SHA256 and SHA-512. |

A `tpm` slot made before its node had an ML-KEM key stays RSA-only until you remove it and add it again. The RSA-only copy stays in the chain history, so only a new key leaves it behind for good. An age slot already wrapped to a plain X25519 recipient still opens, and it stays classical the same way.

### What stays classical, and why

**TPM attestation.** Quotes are signed inside the TPM, so they can only use an algorithm the TPM has, and kanebitsu's attestation key is ECC P-256 with ECDSA. A quote is checked live at unlock time, and its nonce works once and expires after 2 minutes, so a harvested quote is worth nothing later. Someone who can forge P-256 signatures in the future could fake a quote from an approved node. With `approval: manual` they would still need admins to approve. With `approval: auto` the quote is the only gate besides the network, so use manual approval for slots that matter.

**YubiKey age keys.** age-plugin-yubikey and other hardware plugin recipients are classical. Put a hardware slot in a group that also needs a post-quantum slot, such as `2 of [age:age1yubikey1..., age:age1pq1...]`, so breaking the classical one alone opens nothing.

**Azure Key Vault and ssh signers.** Neither Key Vault nor OpenSSH has ML-DSA keys, and an ed25519-sk key on a YubiKey is classical too. Keep these signers below the threshold, as described under signed records.

**Standard Key Vault slots.** Key Vault without a Managed HSM has only RSA and EC keys, so azurekv falls back to RSA-OAEP-256 there. Use a Managed HSM AES key for new slots.

**Webhook certificates under the system roots.** A webhook client without `ca` or `serverCertSHA256` for the server takes an ECDSA or RSA certificate from a public CA. Give your own webhook an ML-DSA certificate and a `ca` or pin in every client.

**Links to clouds, etcd, the Kubernetes API and stock Tang.** Those ends are not kanebitsu, and kanebitsu's TLS rules would break them. The cloud SDKs, the etcd client in `scan-etcd` and client-go keep Go's defaults. Those offer X25519MLKEM768 first but also accept a classical exchange and classical certificates, so whether a link is hybrid depends on the other end.

- A cloud KMS Decrypt response carries a cloud slot's share in the clear inside TLS. A Secrets Manager, Secret Manager or Key Vault response carries a secret value.
- `kanebitsu rewrite` reads every Secret through the Kubernetes API in plaintext.
- etcd traffic carries Secrets already encrypted by the plugin, so a TLS break there exposes only ciphertext for them. Resources the EncryptionConfiguration does not list travel in the clear inside TLS. The etcd v3.7.5 release binary cannot load an ML-DSA certificate, so etcd keeps ECDSA or RSA certificates.
- Stock Tang has no ML-KEM key, so a slot for it stays classical. It may use plain `http://`, because the McCallum-Relyea blinding protects the exchange. A hybrid slot refuses `http://`, because the webhook returns its ML-KEM secret in a response header that only TLS protects.

## Webhook TLS

### How clients check the webhook

The plugin keeps settings per webhook in `tang.servers` in `kms.yaml`, and the CLI in `webhook` in `cli.yaml`. A setting applies to the server with the same scheme, host and port.

| Settings | The client checks | Server certificate |
|---|---|---|
| `ca` | the chain and host name against the CA file | ML-DSA, chain included |
| `serverCertSHA256` | that the leaf's DER hashes to the pin, and the leaf's dates | ML-DSA |
| both | both of the above | ML-DSA, chain included |
| neither | the chain and host name against the system roots | any key type |

The plugin's `tang.caFile` covers every HTTPS tang server without a `tang.servers` entry, under the `ca` rule. An entry with neither `ca` nor a pin still means the system roots.

A client certificate must be ML-DSA in every mode. The plugin sends one only when the server's entry sets `cert` and `key`. The CLI sends `webhook.cert`, and without it presents its admin certificate from `tls.cert` on `pending` and `approve`.

Give a webhook you run a `ca` or a pin in every client. The system roots trust every public CA. Anyone who gets a public CA to issue a certificate for the webhook's host name, or who can one day forge classical signatures during a handshake, can pose as the webhook. Against the tang slot that buys little. A fake webhook holds neither the Tang exchange key nor the pinned ML-KEM key, and a fake relayed input fails the key's check value. It sees the unlock context and the quote, and it can refuse service.

The real risk is `kanebitsu webhook thumbprint`. The thumbprints it prints go into new slots as `thp` and `kem`, and a fake webhook's thumbprints bind those slots to the attacker's keys. Fetch thumbprints with `ca` or a pin set, or check them against the file names in the webhook's `keyDir`.

### What the webhook asks of its clients

`tls.clientAuth` decides which requests need a client certificate. The certificate must chain to `tls.ca` and hold an ML-DSA key, and its common name must be on a list.

| clientAuth | Client certificate needed on | Names allowed |
|---|---|---|
| `none`, the default without `tls.ca` | nothing | none |
| `admin`, the default with `tls.ca` | `/v1/pending` and `/v1/approve`, which answer 401 without one | `adminNames` |
| `all` | every endpoint, so the handshake fails without one | `adminNames` on the admin endpoints. `clientNames` or `adminNames` on the rest. |

A certificate from `tls.ca` with a name that is not on the list gets 403. The webhook does not start with `admin` or `all` and no `adminNames`, with `all` and no `clientNames`, or with `clientNames` under any mode other than `all`.

- `none` lets anyone who reaches the port read the pending list, which shows which node asks for which key. Posting an approval still takes valid signatures, and the webhook keeps inputs only from posts that pass the signature check.
- `admin` hides the pending list and approvals behind admin certificates and leaves the Tang endpoints open. Stock clevis needs that.
- `all` turns away every client without a listed certificate, stock clevis included. It does not stop a stolen master, which carries its own client certificate.

Below `clientAuth: all`, `/v1/challenge` needs no client certificate, so anyone who reaches the port can ask for nonces. Each nonce carries its expiry and an HMAC under a key the webhook draws at start. The webhook keeps nothing for a nonce until a request with it passes attestation, so a flood of challenges takes no room from real unlocks. `all` closes the endpoint to clients without a listed certificate. With `attest: optional`, anyone who reaches `/rec` can also open unattested pending entries and start the notify command. Unattested entries get at most 500 of the 1000 pending places, one attested node gets at most 10, and at most 4 notify commands run at once with 64 more queued. Requests over the pending caps get 503. When the notify queue is full, the webhook skips the command and logs a warning.

### One CA per role

A CA in a trust file vouches for every name. Whoever can issue from a CA that a component trusts can mint a certificate with any name on that component's lists. The name lists keep roles apart when they share a CA, and they stop a stray certificate, but they do not stop a CA holder. Use four CAs, one per role, and list each CA only in the trust files of the components that check that role. A trust file may hold several CA certificates.

- The node agent CA signs the node agent peer certificate. List it in the agents' `ca.crt` and nowhere else, because that certificate reads every cached secret value.
- The master CA signs the plugins' certificates and the webhook's chain fetch certificate. List it in the plugins' `tls.ca`, the webhook's `chain.tls.ca` and the CLI's `tls.ca`. Under `clientAuth: all`, add it to the webhook's `tls.ca` so the plugins' client certificates pass.
- The webhook CA signs the webhook's listener certificate. List it in the `ca` of the plugins' `tang.servers` entry for the webhook, or in `tang.caFile`, and in the CLI's `webhook.ca`.
- The admin CA signs admin certificates, and the CLI's `webhook.cert` if you use one. List it in the plugins' `tls.ca` and the webhook's `tls.ca`.

The chain fetch certificate comes from the master CA because only the masters check it. If the webhook CA signed it, that CA would have to go in the plugins' `tls.ca`, and whoever holds the webhook CA key could then mint admin certificates the plugins accept. [cli.md](cli.md#one-ca-per-role) has the commands for all four.

## Rollback protection

Every verifier stores the newest generation it has accepted and refuses a chain whose newest record is older. Without that, someone who could feed a master an old chain, or restore an old state directory, could bring back a record where a retired key is still active, or where a removed node is still approved and the webhook still accepts its quotes.

| Store | Where | Catches | Misses |
|---|---|---|---|
| `file`, the default | `stateDir/generation`, written through a temp file, fsync and rename | an old chain pushed or pulled from a peer | a deleted file, which turns protection off until the next chain verifies, and a restored state directory, which brings its old number back |
| `tpm-nv` | a file next to a TPM NV counter that moves with every new generation | the same, plus a restored state directory and a deleted file, which no longer match the live counter | root on the node, who can write a file with any generation and the current counter value |

The webhook keeps a generation file of its own, with the SHA-256 of the newest record it verified next to the generation. It refuses a chain whose record at that generation has another hash, so a webhook that has verified a record does not switch to a fork either. The CLI keeps one per cluster on the admin's machine, with the hash of the newest record it verified, and refuses a chain that ends before that generation or holds another record there. A plugin also refuses any push that diverges from the chain it stores, so a master that holds the real chain never switches to a fork. The generation store matters most for a master that starts with an empty or restored state directory, and for the webhook.

## Signed records and signer rotation

A record needs signatures from a threshold of distinct signers in the previous record's set. A signature from outside the set does not count, a second signature from one signer counts once, and two entries in one set may not share a public key, even under different signer types or key encodings. Records sign under the namespace `kanebitsu-record-v1` and approvals under `kanebitsu-approval-v1`, so one can never pass for the other. Verifiers check every signature locally and never call a cloud.

Webhook approvals use the same signer set and threshold as records. The people who can change the policy are the people who can approve an unlock.

The webhook's `cluster` setting ties it to one cluster. It refuses a chain whose records name another cluster before it verifies anything, so when the same admins sign for several clusters, one cluster's chain cannot stand in for another's at the webhook. An approval names the cluster and the request hash of the pending entry it decides, and the webhook refuses it for any other entry, so a body signed at one webhook does not decide a request at another. An approval also ends when the request's hold time is over, whatever expiry the signer chose.

Within the hold the first body still wins, so one signer below the threshold can stall an unlock by posting first, and every retry gives that signer a new entry to stall. The webhook also reuses a verified record for up to 30 seconds unless a request fails the check against it, so a node or signer that a new record removed can still pass there for that long.

**Classical signers.** If a future attacker can forge every classical signer in the set, and those signers reach the threshold by themselves, the attacker can sign the next record with any policy and any signer set, and every master accepts it. Build signer sets from ML-DSA keys. If you need a classical signer, keep the classical signers' count below the threshold.

**Rotation.** `kanebitsu signers set FILE` writes a new set into a record that the old set signs, and from the next record on the new set signs. Rotation does not make old keys harmless. A threshold of the signers trusted at generation k can still sign a different record k+1. Masters that hold the real chain refuse it, because it does not extend what they stored. A verifier that starts from scratch only checks that the chain verifies from the bootstrap signers and is not older than its generation store, so it accepts the fork if someone hands it one. That covers a new master with an empty state directory and a webhook with an empty generation file. A fork that branches off above the generation a webhook has stored still extends what it verified, so the webhook takes it if the fork reaches it before the real record does. An admin machine that never verified the cluster's chain accepts the fork too. Once the CLI has verified the real chain, its generation file holds that record's hash and it refuses the fork. Destroy signer keys when you rotate them out.

**Bootstrap signers.** `bootstrapSigners` in the plugin, webhook and CLI configs is the trust anchor for the whole chain. It must stay the set that signed record 1, so those keys can sign a whole new chain from record 1 for as long as they exist. Destroy them too once the chain has moved on to a new set. In the CLI, set `bootstrapSigners` and `cluster` in `cli.yaml`. Without them, proposals, `record sign`, `record push`, `unlock` and relayed approvals refuse to run, and `record verify` checks record 1 against its own signer set.

## Threshold sharing

Shamir sharing with random polynomials tells someone with fewer than t shares nothing about the secret. kanebitsu's keyring derives each group's polynomial from the group secret and the group's node ID instead, so that an unlocked key can add a slot under any group. The price is that someone holding t-1 shares of a group can test guesses of that group's secret. The secret is an edwards25519 scalar, so each test is one guess out of about 2^252. Grover's algorithm cuts that search to about 2^126 steps, which is still out of reach. The guarantee is computational rather than information-theoretic. This design has not been reviewed yet.

Removing a slot does not revoke it, because the slot's share still opens the same K. To cut a slot off, stage a new key without it, activate, rewrite and archive the old key.

## Operational rules

### Keep an offline recovery path

Each master unlocks its own copy of K, and each master can lose its way in. A TPM gets cleared or replaced, a firmware update moves a bound PCR, a cloud account gets locked, the webhook host dies. If every branch of the policy depends on those, one bad day leaves etcd unreadable for good.

- Keep a branch that needs none of them, such as `2 of [age:age1pq1..., age:age1pq1..., age:age1pq1...]` with the identities held offline by different admins, or password slots whose passphrases sit in a safe.
- Test that branch. Unlock a master with it alone before you need to.
- Keep copies of `chain.json` from a master's state directory with your etcd backups. An etcd backup is useless without a chain that still holds its key.
- Keep a key archived, not dropped, for as long as you keep etcd backups made under it. Rollback protection stops a master from going back to an older chain, so a dropped key stays gone.

### PCR binding and firmware updates

With `tpm.pcrs` set, the node's TPM key and its sealed ML-KEM seed open only while those PCRs hold the values they had when the plugin created the keys. PCR 7 changes with the Secure Boot configuration, a db or dbx update for example, and firmware updates change other PCRs. After such a change the node's tpm slots stop opening for every key.

- Before a firmware or Secure Boot update, make sure the node can unlock through a slot that does not use its own TPM.
- After the update, the node needs new TPM keys. The binding is fixed when the keys are made, so move `tpm-keys.json` out of the state directory and restart the plugin, which creates new ones. An admin then replaces the node's entry in the record with its new node info, removes its old tpm slots and adds new ones. [slots/tpm.md](slots/tpm.md) has the details, including what to do with the NV generation file after a TPM clear.
- List in the webhook's `expectedPCRs` only PCRs that the plugins quote through `tpm.pcrs`, and update the values when the firmware changes.

### Audit Secrets at Metadata level

An audit policy that logs Secrets at Request or RequestResponse level writes every Secret's data into the audit log in plaintext, and from there into wherever the logs go. Log Secrets at Metadata level. That records who read or changed which Secret, without the content:

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets"]
```

Put this rule ahead of any broader rule, because the first rule that matches sets the level. Those Metadata entries are also how you spot the API readers that etcd encryption does nothing against.

### Run the webhook on its own host, with TLS

- Run the webhook on a host that is not one of the masters it unlocks, so a stolen master does not carry its own approval server.
- Set `tls.cert` and `tls.key` to an ML-DSA certificate. Without them the webhook serves plain HTTP, and hybrid slots refuse it. Give every client a `ca` or `serverCertSHA256` for it.
- Set `tls.ca` to the admin CA and `tls.adminNames` to the admins' certificate names. Use `clientAuth: all` with `clientNames` for the plugins' certificates when no stock clevis client needs the webhook.
- Set `attest: required` and `approval: manual` on a webhook whose slots stand between a thief and K.
- Pair each tang slot with admin age slots, as "A compromised webhook" describes, unless you trust the webhook host as much as K itself.
- Treat the notify command's variables as untrusted text. When `KANEBITSU_ATTESTED` is `false` they hold whatever the client sent.

### Keep keys where they belong

- Keep every `pqtls` CA key on an admin machine. The admin CA key mints admin certificates, the master CA key mints plugin and chain fetch certificates, the webhook CA key mints the webhook's listener certificate, and the node agent CA key mints node agent peers.
- Keep `mldsa` key files and other signer keys on the admins' own machines, never on a master, and keep each admin's key somewhere the others' are not. A threshold helps only if one stolen laptop cannot meet it.
- Keep age identities for relayed slots on the admins' machines or hardware keys. Each one is a factor that a compromised webhook cannot supply.
- Prefer cloud credentials for the masters whose private key does not sit in a file on the master, so a copy of the disk does not carry them.

### Encrypt what you mean to

- Add every resource that holds sensitive data to the EncryptionConfiguration. The sample covers `secrets` only.
- After turning the provider on, and after every key activation, run `kanebitsu rewrite` and then `kanebitsu scan-etcd --want ID`. It exits 1 and lists every object that is still in plaintext or under another key.
