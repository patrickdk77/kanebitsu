# kanebitsu admin CLI

`kanebitsu` is the admin tool for the KMS v2 plugin (`kanebitsu-kms`) and the unlock webhook (`kanebitsu-webhook`). It reads status, proposes keyring changes, signs them, pushes them to the masters, feeds operator input to locked keys, approves webhook unlocks, re-encrypts Secrets after a key change and checks etcd for objects still on an old key. It also makes the ML-DSA certificates the components use for TLS.

It never changes anything on its own. A keyring change only lands when the master accepts a record with enough valid signatures.

## Config

The CLI reads `~/.config/kanebitsu/cli.yaml` (or `$XDG_CONFIG_HOME/kanebitsu/cli.yaml`). A missing default file is fine. A file named with `--config` must exist. Unknown keys are an error, so a typo fails instead of being ignored.

```yaml
cluster: prod
masters:
  - https://m1.example:7443
  - https://m2.example:7443
  - https://m3.example:7443
socket: /run/kanebitsu/admin.sock
tls:
  cert: ~/.config/kanebitsu/admin.crt
  key: ~/.config/kanebitsu/admin.key
  ca: ~/.config/kanebitsu/ca.pem
webhook:
  url: https://unlock.example
  ca: ~/.config/kanebitsu/webhook-ca.pem
  cert: ~/.config/kanebitsu/webhook-client/tls.crt
  key: ~/.config/kanebitsu/webhook-client/tls.key
signer:
  id: alice
  mldsa:
    keyFile: ~/.config/kanebitsu/alice.mldsa
bootstrapSigners:
  threshold: 2
  keys:
    - {id: alice, type: mldsa, public: "...", alg: ML-DSA-65}
    - {id: bob, type: mldsa, public: "...", alg: ML-DSA-65}
    - {id: carol, type: awskms, public: "...", keyArn: "arn:aws:kms:...", alg: ML_DSA_SHAKE_256}
identities:
  - ~/.config/kanebitsu/age-identity.txt
```

| Key | Flag | Meaning |
|---|---|---|
| `cluster` | | The cluster name, the same as `cluster` in kms.yaml. Commands that verify the chain refuse a chain or record for any other cluster. |
| `masters` | `--master URL` (repeatable, comma lists work) | Admin URLs of the plugins. The flag replaces the list from the file. A URL without a scheme gets `https://`. |
| `socket` | `--socket PATH` | Local admin socket. Needs root on a master. |
| `tls.cert`, `tls.key` | `--tls-cert`, `--tls-key` | Admin client certificate with an ML-DSA key and client usage. Its CN must be in the plugin's `adminNames`. `webhook pending` and `webhook approve` present it too when `webhook.cert` is unset. |
| `tls.ca` | `--tls-ca` | CA that signed the masters' certificates. |
| `webhook.url` | `--webhook` | Webhook URL. |
| `webhook.ca` | `--webhook-ca` | PEM file of CAs for the webhook's certificate. See Webhook TLS. |
| `webhook.serverCertSHA256` | `--webhook-server-cert-sha256` | SHA-256 of the webhook's leaf certificate in DER form. Webhook TLS lists the forms it takes. |
| `webhook.cert`, `webhook.key` | `--webhook-cert`, `--webhook-key` | ML-DSA client certificate and key for the webhook. See Webhook TLS. |
| `signer` | `--signer-*` | The key you sign with. See below. |
| `bootstrapSigners` | `--bootstrap-signers FILE` | The signer set record 1 must verify against, same format as the plugin's `bootstrapSigners`. Commands that verify the chain need it. |
| `identities` | `--identity FILE` (repeatable) | age identity files for `unlock` and `webhook approve`. |
| | `--timeout` | Per-request timeout for masters and the webhook. Default 2m. |

Paths starting with `~/` expand to your home directory.

### Chain checks

Proposals, `record sign`, `record push`, `unlock` and `webhook approve` with relayed inputs verify the chain before they print, sign, push or decrypt anything. They need `bootstrapSigners` and `cluster`, and refuse to run without either. The chain must verify from record 1 against `bootstrapSigners`, name the configured cluster, and pass the generation file check below. An empty chain passes only while the cluster has no generation file, so `init` and `record sign` of record 1 refuse once one exists. `record verify` needs neither setting. Without `bootstrapSigners` it checks record 1 against its own signer set.

### Generation files

`record verify` and the commands above remember the newest generation they verified for each cluster, with the SHA-256 of that record's body. They keep both in `generations/CLUSTER` in the directory that holds the config file: `~/.config/kanebitsu/generations/prod` by default, or next to the file you name with `--config`. When a chain ends before the stored generation, or holds another record at that generation, the CLI refuses it and exits 1, and the message names the generation and the file. Every record in an old chain or a fork still carries valid signatures, so the generation file is the only way the CLI can tell that a master serves one. A file written by an older CLI holds the generation alone. The CLI takes it as it is and adds the hash the next time it verifies the chain.

Each cluster gets its own file. In the file name, a cluster name keeps `a` to `z`, `0` to `9`, `-`, `_` and `.`, and every other byte, a leading `.` included, becomes `%XX`.

A cluster you rebuild under its old name starts again at generation 1, and the CLI refuses its chain until you delete that cluster's file. Delete it only when you rebuilt the cluster yourself. A master that serves an old chain is what the file exists to catch.

### TLS

Links to the masters and to `node add --from` use configs from the shared `github.com/patrickdk77/kanebitsu/pqtls` module. They allow TLS 1.3 only, with `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` as the only key exchanges, and every certificate needs an ML-DSA key. The CLI refuses a server whose certificate or chain holds an ECDSA or RSA key, and it refuses to load an admin certificate that is not ML-DSA. A server that offers only classical key exchanges or only TLS 1.2 fails the handshake. `kanebitsu pki` makes the certificates.

The etcd and Kubernetes API clients in `scan-etcd` and `rewrite` keep Go's defaults. They offer `X25519MLKEM768` first, still talk to servers that lack it, and accept ECDSA and RSA certificates.

### Webhook TLS

`webhook pending`, `webhook approve` and `webhook thumbprint` check the webhook's certificate in one of four ways. Which one depends on whether you set `webhook.ca`, `webhook.serverCertSHA256`, both or neither.

| You set | The CLI checks | Server certificates |
|---|---|---|
| `ca` | The chain verifies against the CAs in the file, and the certificate covers the host in the URL. | ML-DSA, chain included |
| `serverCertSHA256` | The leaf's SHA-256 matches, and the current time falls within the leaf's validity dates. The CLI skips the chain and the host name. | ML-DSA, every certificate the server sends |
| both | Everything in the two rows above. | ML-DSA, chain included |
| neither | The chain verifies against the system roots, and the certificate covers the host in the URL. | Any key type |

Every mode requires TLS 1.3 and one of the three hybrid key exchanges. Public CAs do not issue ML-DSA certificates yet, so the system-roots mode takes an ECDSA or RSA certificate. A webhook that runs on certificates from `kanebitsu pki` should get `ca` or `serverCertSHA256`. With either set, the CLI trusts only your CA or your one certificate, and it refuses any key that is not ML-DSA.

The pin is the SHA-256 of the leaf certificate's DER encoding:

```
openssl x509 -in webhook/tls.crt -outform DER | sha256sum
openssl x509 -in webhook/tls.crt -noout -fingerprint -sha256
```

The CLI takes the output of either command as is. It wants 64 hex characters in either case, with or without colons or spaces between bytes, and it ignores everything up to an `=`, so the `sha256 Fingerprint=` prefix of the second command does no harm. Each time the webhook gets a new certificate, cli.yaml needs the new pin.

With `webhook.cert` and `webhook.key` set, the CLI presents that certificate on every webhook request, `thumbprint` included. It must be ML-DSA and chain to the webhook's `tls.ca`, and `kanebitsu pki issue --client` makes one. The CLI sends it only when its CA is one the webhook names in the handshake. A certificate from any other CA stays unsent, the webhook answers `HTTP 401: client certificate required`, and `pending` and `approve` add a note that names the certificate the CLI did not send. Without them, `pending` and `approve` present the admin certificate from `tls.cert`, and `thumbprint` presents none. A webhook with `tls.clientAuth: all` wants a certificate on every endpoint, so `thumbprint` needs `webhook.cert` there.

The three webhook commands check these settings before they send anything. Each of these stops the command with exit status 1: a pin that does not hold 64 hex characters, `cert` without `key` or the reverse, a file that does not exist, and a client certificate that is not ML-DSA. Other commands ignore the settings, so `pki issue` can create files that cli.yaml already names.

`webhook thumbprint URL` uses these settings for a URL with the same scheme, host and port as `webhook.url`. When `webhook.url` is unset, it uses them for any URL. Every other server, such as a stock Tang server, gets the system-roots mode and no client certificate. A stock Tang server behind a TLS proxy needs a proxy that speaks the hybrid key exchanges, and a certificate from a CA in the system roots. A plain `http://` URL has no TLS, and classical tang slots may use one to reach a stock Tang server.

### Which master a command talks to

With `socket` set (and no `--master` flag) every command uses the socket. Otherwise:

- `status`, `record show`, `record verify`, proposals and `record push` use the first master that answers. A master that answers with an HTTP error does not fall through to the next one, because that error is the answer.
- `status --all` asks every master.
- `unlock` walks every master in turn. Each master unlocks its own copy of K, so after a full outage one `unlock` run handles them all. You type each passphrase once.
- `key activate` checks every master in `masters`, even in socket mode, and only falls back to the socket when no masters are configured.

### Signers

Set exactly one of these under `signer`.

| Config | Flags | Notes |
|---|---|---|
| `ssh: {keyFile: PATH}` | `--signer-ssh-key-file` | OpenSSH or PEM private key. An encrypted key prompts for its passphrase. |
| `ssh: {agent: KEY}` | `--signer-ssh-agent` | A key in the agent at `SSH_AUTH_SOCK`. KEY is a `SHA256:` fingerprint (prefix and padding optional), an `MD5:` fingerprint, the agent's comment for the key, or the public key line. Use this for ed25519-sk keys on a YubiKey. |
| `awskms: {keyArn, alg, region}` | `--signer-awskms-key-arn`, `--signer-awskms-alg`, `--signer-awskms-region` | `alg` is `ECDSA_SHA_256`, `ECDSA_SHA_384` or `RSASSA_PSS_SHA_256`. The region comes from the ARN unless you set it. Credentials come from the AWS SDK default chain. |
| `gcpkms: {keyName, alg}` | `--signer-gcpkms-key-name`, `--signer-gcpkms-alg` | `keyName` is the full `cryptoKeyVersions/N` name. Credentials come from Application Default Credentials. |
| `azurekv: {keyId, alg}` | `--signer-azurekv-key-id`, `--signer-azurekv-alg` | `keyId` is the versioned key URL. `alg` is `ES256`, `ES384` or `PS256`. Credentials come from `DefaultAzureCredential`. |
| `mldsa: {keyFile: PATH}` | `--signer-mldsa-key-file` | A local ML-DSA-65 key made with `kanebitsu signer keygen`. |

The awskms and gcpkms signers also take ML-DSA keys. For AWS use a key with key spec `ML_DSA_65` and `alg: ML_DSA_SHAKE_256`. For GCP use a key with algorithm `PQ_SIGN_ML_DSA_65` and the same name as `alg` (`PQ_SIGN_ML_DSA_44` and `PQ_SIGN_ML_DSA_87` work too).

Build signer sets from ML-DSA keys. An ssh, ECDSA or RSA signer key in the set is a key a future quantum attacker could recover from its public half and then use to sign a record with a weaker policy. OpenSSH and Azure Key Vault have no ML-DSA keys, so ssh and azurekv signers stay classical.

`signer.id` (`--signer-id`) is the ID that goes into signatures and into the signer set. It defaults to a `SHA256:` fingerprint for ssh and mldsa keys, and to the key name for cloud keys.

ssh signatures are binary sshsig blobs (PROTOCOL.sshsig) with sha512 and the kanebitsu namespace, so `ssh-keygen -Y verify -n kanebitsu-record-v1` checks them too.

`kanebitsu signer pubkey` prints the `SignerKey` JSON for your signer. Collect one from each admin to build the signer set file. For an mldsa key it prints `type: mldsa`, `alg: ML-DSA-65` and the raw 1952-byte public key in base64 as `public`.

`kanebitsu signer keygen --type mldsa --out FILE` creates an ML-DSA-65 key file with mode 0600 and prints its `SignerKey` JSON. It refuses to overwrite an existing file. Point `signer.mldsa.keyFile` at it.

## Certificates

```
kanebitsu pki ca --cn NAME --out DIR [--days N]
kanebitsu pki issue --ca DIR --cn NAME [--dns NAME] [--ip ADDR] [--server] [--client] --out DIR [--days N]
```

`pki ca` writes an ML-DSA-65 CA to `ca.crt` and `ca.key` in DIR. It is valid for 3650 days unless `--days` says otherwise. `pki issue` reads `ca.crt` and `ca.key` from the `--ca` directory and issues an ML-DSA-65 certificate, valid for 365 days by default. It writes `tls.crt`, `tls.key` and a copy of `ca.crt` to its own DIR. The node agent's Secret uses the same three names.

Key files get mode 0600, and a DIR the command creates gets mode 0700. Neither command overwrites anything. If one of its output files exists, it exits 1 before it writes any of them, so give each certificate its own DIR.

`--dns` and `--ip` repeat and take comma lists. Clients match the host in the URL against these entries and ignore the CN, so a server certificate needs every name and address that clients use to reach it. `--server` and `--client` set the extended key usage, and a certificate needs at least one of them.

Each component needs these certificates:

| Component | Flags | CN | CA | Config |
|---|---|---|---|---|
| KMS plugin on `peerListen` | `--server --client` | The node name. The other masters list it in `peerNames`. | master | `kms.yaml` `tls` |
| Webhook chain fetch | `--client` | The masters list it in `peerNames`. | master | `webhook.yaml` `chain.tls` |
| Webhook listener | `--server` | Not checked | webhook | `webhook.yaml` `tls` |
| Admin CLI | `--client` | The admin. Every plugin lists it in `adminNames`, and the webhook in `tls.adminNames`. | admin | `cli.yaml` `tls` |
| Node agent peers | `--server --client` | A name from the agents' `-peer-names`, `kanebitsu-node` by default | node agent | Secret `kanebitsu-node-tls` |

A plugin serves the admin and peer API on `peerListen` and connects to the other masters to pull and push the chain, so it needs both usages. Its `--dns` or `--ip` entries must cover its URL in the other masters' `peers` and in your `masters`. The webhook's entries must cover the host in `webhook.url` and in every tang slot URL.

Node agent peers serve and connect too, so they need both usages as well. An agent accepts a peer only when its certificate chains to the agent's `ca.crt`, lists serverAuth and clientAuth itself, has an ML-DSA key and carries a common name from `-peer-names`. The name must match exactly. The agents dial pod IPs, so DNS names and addresses in the certificate count for nothing. Every node can share one certificate.

### One CA per role

A component that trusts a CA accepts every certificate that CA signs, under any name on that component's lists. The name lists keep apart roles that share a CA, but they do not stop whoever holds the CA key. So give each role its own CA, and put each CA only in the trust files of the components that check that role. A trust file may hold several CA certificates.

| CA | Signs | Goes in |
|---|---|---|
| node agent | the node agent peer certificate | the agents' `ca.crt`, and nowhere else. A peer certificate reads every secret value the agents hold. |
| master | plugin certificates and the webhook's chain fetch certificate | the plugins' `tls.ca`, the webhook's `chain.tls.ca` and the CLI's `tls.ca`. Under `clientAuth: all`, add it to the webhook's `tls.ca` so the plugins' client certificates pass. |
| webhook | the webhook's listener certificate | the `ca` of the plugins' `tang.servers` entry for the webhook, or `tang.caFile`, and the CLI's `webhook.ca` |
| admin | admin certificates, and `webhook.cert` if you use one | the plugins' `tls.ca` and the webhook's `tls.ca` |

The chain fetch certificate comes from the master CA because only the masters check it. Issued from the webhook CA, it would put that CA in the plugins' `tls.ca`, and whoever holds the webhook CA key could then mint admin certificates the plugins accept.

Four CAs for a cluster:

```
kanebitsu pki ca --cn "prod node agent CA" --out ~/node-ca
kanebitsu pki ca --cn "prod master CA" --out ~/master-ca
kanebitsu pki ca --cn "prod webhook CA" --out ~/webhook-ca
kanebitsu pki ca --cn "prod admin CA" --out ~/admin-ca
kanebitsu pki issue --ca ~/master-ca --cn m1 --dns m1.example --server --client --out m1
kanebitsu pki issue --ca ~/master-ca --cn webhook-chain --client --out webhook-chain
kanebitsu pki issue --ca ~/webhook-ca --cn webhook --dns unlock.example --server --out webhook
kanebitsu pki issue --ca ~/admin-ca --cn alice --client --out alice
kanebitsu pki issue --ca ~/node-ca --cn kanebitsu-node --server --client --out node
cat ~/master-ca/ca.crt ~/admin-ca/ca.crt > m1/tls-ca.pem
```

The `ca.crt` that `pki issue` copies into each DIR holds only the CA that signed it. A plugin's `tls.ca` needs the master and admin CAs, so point it at a file like `m1/tls-ca.pem`.

Keep every `ca.key` on an admin machine. No component reads one.

## Commands

### Status

```
kanebitsu status [--all]
```

Prints node, cluster, generation and active key, then one line per key with its state, whether it is loaded, the slots that opened it and the last unlock error. Slots that wait for a passphrase or an age secret show up under "pending operator slots". With `--all` the exit status is 1 if any master did not answer.

### Proposals

```
kanebitsu init --policy EXPR --signers FILE
kanebitsu key stage --policy EXPR
kanebitsu key activate ID
kanebitsu key retire ID
kanebitsu key archive ID
kanebitsu key drop ID
kanebitsu slot add ID --parent NODEID SPEC
kanebitsu slot remove ID SLOTID
kanebitsu node add NAME --from URL
kanebitsu node remove NAME
kanebitsu signers set FILE
```

Each of these fetches the chain, verifies it as Chain checks describes, and asks the master for the next record. Before signing, the CLI compares that record with the newest one in the chain. The generation must be n+1, the parent must be the hash of record n, the format must stay the same, the cluster must be the configured one, and the record must differ exactly as the command implies. If it changes anything more, the CLI names the difference and exits 1 without signing. Otherwise it prints the change, signs, and pushes the full chain with the new record appended. The master forwards it to its peers.

| Command | What the record may change |
|---|---|
| `init` | It is record 1, with no parent, the `--signers` set, one node and one active key whose policy is EXPR. |
| `key stage` | It appends one staged key with a new key ID, whose policy is EXPR. |
| `key activate ID` | ID goes from staged or retiring to active, and the old active key goes to retiring. |
| `key retire ID` | ID goes from staged to retiring. |
| `key archive ID` | ID, which must not be active, loses its policy and gets an archive blob wrapped by the active key. |
| `key drop ID` | ID leaves the key list. It must not be active or wrap an archived key. |
| `slot add ID --parent NODEID SPEC` | Group NODEID of key ID gets one new leaf for SPEC, at the end, numbered from the group's `nextIndex`. |
| `slot remove ID SLOTID` | Leaf SLOTID leaves its group in key ID, and the group's `nextIndex` keeps its number from being used again. |
| `node add NAME` | The node list gets NAME at the end, with the node info fetched from `--from`. |
| `node remove NAME` | NAME leaves the node list. |
| `signers set FILE` | The signer set becomes the one in FILE. |

For a policy or a new leaf, the CLI builds the tree the keyring would build and compares node IDs, thresholds, slot types, slot IDs and params. A `tpm` leaf's `pub` and `kem` must match that node's entry in the newest record. The master supplies the new key ID, the check value and the wrapped secrets. The CLI never holds K, so it checks only that the key ID has the right form, the check value has 32 bytes and no slot is empty.

Every proposal command takes `--out FILE`. With it the CLI writes the record with your signature to FILE and stops. When the signer threshold is above 1 you have to use `--out`, and the CLI refuses before it asks the master for anything.

Notes per command:

- `init` takes the signer set from `--signers` (JSON or YAML). The CLI counts the signatures on record 1 against `bootstrapSigners`, and the plugins check it against their own `bootstrapSigners`, so the three sets should match.
- `init`, `key stage` and `slot add` with a `password:NAME` leaf prompt twice, without echo, for each new passphrase.
- `init`, `key stage` and `slot add` refuse an `age:` leaf with an X25519 recipient, `age1...` without a plugin name, before they send the proposal. Use an `age1pq1` recipient or a plugin recipient. `record sign` refuses a record that adds such a slot.
- `key activate` first asks every master for status. If any master does not have the key loaded or does not answer, it prints those masters with the reason and exits 1 without proposing.
- `slot add` passes SPEC through as written, for example `tpm:m4`, `tang:https://unlock.example/?thp=AbC`, `gcpkms:projects/p/locations/l/keyRings/r/cryptoKeys/k`. `--parent` is the policy node ID of the group, such as `r` or `r.1`.
- `signers set` prints each signer with the first 16 hex characters of the SHA-256 of its public key, and its key ARN or key name. A signer that keeps its ID but gets another key gets its own line, such as `signer bob changes key: ...`. `record sign` prints the same lines for a signer change, so compare the fingerprints with the keys you collected before you sign.
- `node add` fetches `/v1/node-info` from the new node's plugin at `--from` (an https URL, or a socket path) and refuses if the reported name differs from NAME. TPM slots for the new node are separate `slot add` proposals.

### Collecting signatures

```
kanebitsu record show [--chain] [FILE]
kanebitsu record verify
kanebitsu record sign FILE [--chain FILE]
kanebitsu record push FILE
```

A 2-of-3 change looks like this:

```
alice$ kanebitsu key stage --policy '1 of [2 of [tpm:m1, tpm:m2, tpm:m3], awskms:arn:aws:kms:...]' --out next.json
alice$ scp next.json bob:
bob$   kanebitsu record show next.json
bob$   kanebitsu record sign next.json
bob$   kanebitsu record push next.json
```

`record sign` checks the file before it signs. For generation 2 and later it needs the chain. It fetches the chain from a master, or reads `--chain FILE`, which takes the output of `GET /v1/chain` or a plugin's `chain.json`, and verifies it as Chain checks describes. The record must name the configured cluster. It works out which command the change matches, runs the same checks as the proposal commands and prints the change. It refuses a record that no single command explains. Record 1 needs no chain, but the cluster must not have a generation file yet. The check cannot know which change the proposing admin meant, so `record show FILE` is still the way to read a record before your signature goes on it.

Then `record sign` adds your signature to the file in place. Signing twice with the same ID replaces the old signature. `record push` verifies the master's chain, then counts valid signatures from the signer set of its newest record (or the bootstrap set for record 1). It pushes only when that count reaches the threshold, and otherwise prints the count and exits 1.

`record show` prints the newest record, every record with `--chain`, or a record file. Each record gets a `#` line with its generation, body hash and signers, then the signed JSON body as is, so what you read is what you sign. `record verify` runs the full chain check from record 1, then checks the newest generation against the cluster's generation file and stores it there. Without `bootstrapSigners` it checks record 1 against its own signer set and says so in the result line.

### Unlock

```
kanebitsu unlock [--key ID] [--slot ID] [--identity FILE...]
```

For every pending operator slot on each master:

- `password` slots prompt for the passphrase without echo.
- `age` slots are decrypted on your machine with your age identity files, including plugin identities such as age-plugin-yubikey. The CLI sends the decrypted secret, and your identity never leaves the machine. Slots your identities cannot open are skipped.

Before it prompts or decrypts anything for a master, the CLI fetches that master's chain and verifies it as Chain checks describes. It refuses a master whose status names another cluster than its verified chain. It decrypts an age slot with the cluster, params and wrapped secret from the verified record, never from the master's status, and skips a pending age slot the record does not hold.

The CLI stops sending input for a key as soon as that master reports it loaded. For a key that is still not loaded, its line shows the master's last unlock error, for example a wrong passphrase. The exit status is 1 if a key named with `--key`, or a key the CLI sent input for, is still not loaded on some master. Without a terminal, passphrases are read one per line from stdin.

### Webhook approvals

```
kanebitsu webhook pending
kanebitsu webhook approve ID [--deny] [--ttl 10m] [--identity FILE...] [--password-slot ID...] [--chain FILE]
kanebitsu webhook thumbprint URL
```

`approve` signs an approval for one pending entry, or a denial with `--deny`, and posts it with your one signature. When the signer threshold is above 1, each admin runs `webhook approve ID` on their own machine with their own signer. The webhook adds each valid signature and answers the held request once enough distinct signers have signed. `pending` shows the signers it has counted so far.

The approval body names the request ID, the decision, the expiry, and the cluster and request hash of the pending entry, so the webhook takes it for that request alone. When the entry names a cluster, it must match `cluster` in cli.yaml. An unattested entry names no cluster. If admins share signer keys across clusters, a signature on such an entry also decides a request with the same ID and request hash at another webhook. `attest: required` keeps unattested entries out. The webhook accepts one approval body per request, byte for byte. So `approve` first reads the entry from `GET /v1/pending`. If an earlier admin's body is there, it signs exactly those bytes. Before that it checks that the body names this entry's ID, cluster and request hash, and that it expires no later than `--ttl` from now. A body with a later expiry needs a longer `--ttl`. Otherwise it builds a new body that expires `--ttl` from now. It never signs a body with another decision than the one you asked for. Once someone has approved, `approve --deny` fails and names who signed, and the same holds the other way round. If two admins post new bodies at the same moment, the second gets a conflict error. Running `approve` again signs the stored body.

#### Relayed admin keys

A policy such as `2 of [tang:URL, age:RECIPIENT]` needs the webhook and an admin's age key together. The webhook holds the Tang exchange key, so a compromised webhook could open a plain tang slot by itself. It never sees the age slot's secret, so it cannot open this key.

When a plugin asks the webhook to open the tang slot of such a key, the pending entry lists the key's operator slots. `webhook approve ID --identity FILE` answers the age slots with the approval, and `--password-slot ID` answers a password slot:

1. It fetches the chain from a master, or reads `--chain FILE`, and verifies it as Chain checks describes, against `bootstrapSigners` from cli.yaml or `--bootstrap-signers` and the `cluster` from cli.yaml. Without either it refuses. From the webhook it takes only the pending entry. The node's TPM keys and the slots' wrapped secrets come from the verified record.
2. It decrypts each listed age slot it holds an identity for, on your machine, the way `unlock` does. It skips slots your identities cannot open. For each password slot named with `--password-slot`, it prompts for the passphrase without echo. It skips listed password slots you did not name, and prints a line for each slot it skips.
3. It seals each secret or passphrase to the node's TPM in the hybrid RSA and ML-KEM-768 format, bound to the cluster, the key, the slot and the request hash in the pending entry. The node cannot open an input bound to another request, node, key or slot.
4. It posts the sealed inputs next to your signature. With a threshold above 1, each admin adds their own inputs to the same stored body.

A relayed age slot gives the node one share and nothing else. A relayed password slot gives it the passphrase. The plugin opens the input with its TPM and keeps the passphrase in memory, so root on that node can read it. Give admins age keys, and keep `--password-slot` for policies that already have password slots. The flag takes a slot ID such as `password-ops`, repeats and takes comma lists. Before it fetches the chain, the CLI refuses an ID that the pending entry does not list as an operator slot. After it verifies the chain, it refuses an ID that is not a password slot. Both refusals come before any decrypt or prompt.

The relay is post-quantum only. If the node's entry in the verified record has no `tpmKemPub`, its ML-KEM key, the CLI refuses and says so. It also refuses, before it decrypts anything, when the pending entry names a cluster, node, key or slot that the verified record does not hold, or carries no request hash. The result line names the slots it sealed, for example `p-1: approve sent as alice, with input for age-0 sealed to node m2`. `--deny`, or an approval with neither identity files nor `--password-slot`, sends no inputs and fetches no chain.

#### Thumbprints

`thumbprint` prints one `thp` line per signing key in the Tang advertisement and one `kem` line with the SHA-256 thumbprint of the server's ML-KEM-768 key. Put a `thp` value and the `kem` value in the query of a `tang:` leaf, for example `tang:https://unlock.example/?thp=AbC&kem=XyZ`. A stock Tang server has no ML-KEM key and prints `kem none`, and its slots stay classical. The Webhook TLS section above says what `thumbprint` checks on an `https://` URL.

### Re-encrypting and checking etcd

```
kanebitsu rewrite [--resources secrets,...] [--kubeconfig PATH]
kanebitsu scan-etcd --endpoints URLS --cacert FILE --cert FILE --key FILE [--resources secrets] [--provider kanebitsu] [--want ID]
```

After `key activate`, `rewrite` lists every object of each resource in all namespaces and writes each one back unchanged, so the apiserver encrypts it with the new active key. It runs 4 updates at a time and retries a conflict by re-reading the object, up to 5 times. It prints listed, updated, gone (deleted during the run) and failed counts per resource, and exits 1 if anything failed. Resource names work the way kubectl takes them: `secrets`, `configmaps`, `deployments.apps`. The kubeconfig defaults to `KUBECONFIG`, then `~/.kube/config`, then in-cluster config.

`scan-etcd` reads every key under `/registry/<resource>/` at one etcd revision and counts objects per key ID. A value with the `k8s:enc:kms:v2:<provider>:` prefix gets its key ID from the EncryptedObject protobuf. Plaintext counts as `identity`. Other providers count under their prefix, for example `k8s:enc:aescbc:v1:key1`. With `--want` (repeatable, comma lists work) it lists every object whose key ID is not on the list and exits 1, so a script can use it as the check that a rewrite finished:

```
kanebitsu scan-etcd --endpoints https://198.51.100.1:2379 --cacert ca.crt --cert etcd-client.crt --key etcd-client.key --want k20261221-3fa9c1d2
```

## Exit status

0 on success. 1 on any error, a refused `key activate`, a proposal or record file that changes more than its command implies, a chain older than its generation file or forked from it, a push below the threshold, failed rewrites, or `scan-etcd` objects not on `--want`. The CLI prints no warnings before it runs a command. Errors go to stderr after the fact.
