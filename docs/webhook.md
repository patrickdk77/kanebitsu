# kanebitsu-webhook

kanebitsu-webhook is a Tang server with a human in the loop. It answers the Tang protocol, so `clevis` and the kanebitsu `tang` slot can bind secrets to it, and it adds attestation, approval and a post-quantum half that a stock Tang server does not have.

A `tang` slot in a key's policy points at this server. When a KMS plugin unlocks that slot, it sends a TPM quote with its recovery request. The webhook checks the quote against the node's attestation key in the newest signed keyring record, then holds the request until admins approve it with signatures, deny it, or the hold time runs out.

## Endpoints

| Request | What it does | Client certificate |
|---|---|---|
| GET /adv, GET /adv/{thp} | Tang advertisement, a JWS signed with ES512 by every advertised signing key. `{thp}` may name a rotated signing key, which then signs too. | with `clientAuth: all` |
| POST /rec/{kid} | Tang recovery. The body is the client's blinded P-521 point as a JWK with `alg` ECMR. | with `clientAuth: all` |
| POST /v1/challenge | Returns `api.ChallengeResponse` with a single-use nonce that expires after 2 minutes. The nonce carries its expiry and an HMAC under a key the webhook draws at start, so the webhook stores nothing per challenge. | with `clientAuth: all` |
| GET /v1/kem | The server's ML-KEM-768 encapsulation key as `{"kty":"AKP","alg":"ML-KEM-768","pub":"..."}`. | with `clientAuth: all` |
| GET /v1/pending | JSON array of `api.PendingUnlock`, oldest first. `requestHash` names the exact request, as "Relayed admin inputs" describes. An entry with a stored approval body that has not expired carries it in `approval`, and `signers` lists the signer IDs that count so far. | with `clientAuth` admin or all |
| POST /v1/approve | Takes an `api.SignedApproval` with one or more signatures and any relayed `inputs`. Returns the `api.PendingUnlock` with `approval` and `signers` filled in, with 202 while it needs more signatures and 200 once the request is decided. | with `clientAuth` admin or all |

Paths with doubled slashes work the way they do in tangd, so a clevis URL that ends in `/` still reaches `/adv`.

## What happens to a recovery request

1. The webhook looks up the exchange key named by `{kid}`. It accepts any JWK thumbprint hash that Tang accepts, S1 through S512. An unknown kid gets 404.
2. It parses the request JWK and refuses private key material, other curves and other algorithms with 400.
3. If the request carries the three kanebitsu headers, it checks them.
   - `X-Kanebitsu-Nonce` is the base64 nonce from `/v1/challenge`. The webhook checks its HMAC and expiry. A nonce counts as used once a request with it passes attestation, and the webhook remembers it until it expires. A forged, used or expired nonce gets 403, and so does one issued before the webhook last restarted.
   - `X-Kanebitsu-Unlock` is base64 JSON of `api.UnlockContext`: cluster, node, key ID, slot ID, and in `operator` the admin slots the node wants answered through this request.
   - `X-Kanebitsu-Attestation` is base64 JSON of `api.Attestation`, a TPM quote over `SHA-256(nonce || unlock || request body)`. Here `unlock` is the exact base64 text of the `X-Kanebitsu-Unlock` header. The webhook hashes the header it received, so a node that attested one key or slot gets 403 when it names another.
   - The cluster must match the newest verified record, the node must be in that record, and the quote must verify against the node's `tpmAkPub`. With `expectedPCRs` set, the quote must also cover each listed PCR with exactly the listed value. Any failure gets 403.
4. A request without those headers gets 403 when `attest: required`. With `attest: optional` it goes on unattested, which is how stock clevis talks to this server.
5. With `approval: auto` the webhook answers at once. With `approval: manual` it creates a pending entry, runs the notify command, and holds the request. An approval answers it, with any relayed inputs in `X-Kanebitsu-Inputs`. A denial returns 403. When `hold` runs out it returns 503. The request gets 503 at once, with no pending entry, when 1000 entries are pending, when it is unattested and 500 unattested entries are pending, or when its node already has 10 entries pending.
6. If the request carries `X-Kanebitsu-KEM`, the webhook decapsulates the ML-KEM ciphertext and returns the shared secret in the same response header. It does this only after step 5 succeeds, so a denied or expired request never sees it.

The tang slot maps 403 to `api.ErrDenied`, and 5xx, timeouts and connection errors to `api.ErrUnavailable`.

## Approvals

An admin signs an `api.Approval` under the namespace `kanebitsu-approval-v1`. It names the pending ID, the cluster and `requestHash` of the pending entry, the decision `approve` or `deny`, and an expiry time. The CLI does this with `kanebitsu webhook approve ID [--deny] [--ttl 10m]`.

The signatures can come in one post or in several, so each admin can sign on their own machine. The webhook checks each signature against the signer set of the newest record it has verified. It fetches the chain again first when that record is 30 seconds old or more, or when no signature in the post is valid against it.

- A post larger than 1 MiB gets 413 before any other check, and the webhook records nothing from it.
- A post with no valid signature from that set gets 403. Signatures from unknown signers or with bad bytes are skipped when another signature in the post is valid.
- An approval that has expired gets 403. Once the request's hold time is over, counted from when the request arrived, its approvals count as expired too, whatever their `expires` says.
- An ID that matches no pending entry gets 404.
- An approval whose `cluster` or `requestHash` differs from the pending entry gets 403. A body signed for one webhook's entry therefore cannot decide another webhook's entry with the same ID. An unattested entry has no cluster, and its approval leaves `cluster` out.
- The first body with a valid signature becomes the stored body for that pending ID. Every admin has to sign the same bytes, expiry time included. `GET /v1/pending` returns the stored body in `approval`, and `kanebitsu webhook approve` signs that body when there is one. It builds a new body only when there is none.
- While the stored body has not expired, a post whose body differs by one byte or more gets 409, whatever its signatures.
- Once the stored body expires it cannot collect more signatures. `GET /v1/pending` stops showing it, and the next post with a valid, unexpired body replaces it. The webhook drops the signatures it collected for the old body, so every admin signs again.
- The webhook counts distinct signers that are in the newest record's signer set with the key they signed with. A signer who posts twice counts once. A signer that a newer record removed stops counting after the webhook's next fetch, up to 30 seconds later. `signers` in the pending entry lists the signers that count. `GET /v1/pending` uses the newest record the webhook has already verified and does not fetch the chain.
- Below the threshold the answer is 202 with the pending entry. When the count reaches the threshold, the webhook answers the held request with the decision and returns 200. A denial needs the threshold too.

Each pending entry takes one decision, and a post for a decided ID gets 404.

The first body wins, so one signer can stall an unlock. A signer below the threshold who posts first, a denial for example, makes every other body get 409 until that body expires, which is at the latest when the request's hold ends. The node's next attempt is a new request with a new pending ID, and the same signer can post first again. Only a record that takes the signer out of the set ends it.

## Relayed admin inputs

The webhook holds the Tang exchange key. Whoever takes over the webhook host and has a copy of the keyring can open a plain tang slot without asking anyone, because the webhook itself runs the attestation and approval checks. A policy that pairs the tang slot with admin age slots holds up against that, for example `2 of [tang:URL, age:RECIPIENT]` or `2 of [tang:URL, 2 of [age:A, age:B, age:C]]`. The admins answer the age slots through the webhook, and their private keys never leave their own machines.

1. When the KMS plugin unlocks a key whose tang slot sits in a group next to operator slots, it lists those slot IDs in `operator` in the unlock context. The quote covers the unlock header, so a request whose list changed after the node attested it gets 403.
2. The pending entry shows `requestHash`, the lowercase hex SHA-256 of the exact `X-Kanebitsu-Unlock` header text followed by the request body. The body is the node's fresh blinded point, so the hash names this one request. An unattested request has no unlock header, and its hash covers the body alone. `tangslot.RequestHash` computes the same value.
3. Each admin runs `kanebitsu webhook approve ID --identity FILE`, and adds `--password-slot ID` for a password slot. The CLI decrypts the age slots it holds identities for, prompts for the passphrase of each named password slot, seals each secret or passphrase to the node's TPM, bound to the key, the slot and `requestHash`, and posts the sealed blobs in the approval's `inputs`. [cli.md](cli.md) has the details. Inputs sit outside the signed body, so several admins sign the same stored body and each adds their own inputs.
4. The webhook takes inputs from every post that passes the signature, expiry, ID and body checks. It keeps an input only if its `slotId` is in the entry's `operator` list, and logs the others at warn as dropped. A later input for a slot replaces the earlier one. The webhook never parses `sealed` and has no key that opens it.
5. When the request is approved, the response carries every kept input in `X-Kanebitsu-Inputs` as base64 JSON of `[]api.SealedInput`, in the order of the `operator` list. A denial, a hold timeout or a request the client gave up on gets none.
6. The node opens each input with its own TPM. An input sealed for another request, node, key or slot does not open, and the key's check value catches a wrong secret.

The operator list travels in the attested unlock header, so relaying needs `attest=tpm` on the tang slot. Under `attest=none` the entry has no list and the webhook drops every input.

One entry keeps at most 32 inputs and 64 KiB, counting each input's slot ID and sealed bytes. A post that would push the entry past either limit gets 413, and the webhook records nothing from it, signatures included. Dropped inputs do not count. A sealed input for a 32-byte secret is 1405 bytes: a version byte, the RSA-2048 and ML-KEM-768 ciphertexts, the GCM nonce and tag, and the secret. After both base64 layers a full entry makes a response header of about 120 KB, so check the response header limit of any proxy in front of the webhook. nginx sets it with `proxy_buffer_size`, which defaults to 4k or 8k.

A compromised webhook can refuse service or drop inputs. It cannot open a key whose policy needs an admin slot.

The CLI relays the age slots its identities open, and the password slots you name with `--password-slot ID`. It skips every other operator slot and prints a line for each one. The plugin takes a relayed password input as that slot's passphrase, so the node learns the passphrase, and root on that node can read it. Prefer age slots, and relay a password slot only when the policy already has one.

## Notify command

`notify` is an argv list, off by default. The webhook runs it once per new pending entry, with a one minute timeout, and adds these variables to its own environment.

| Variable | Value |
|---|---|
| KANEBITSU_PENDING_ID | the ID to approve or deny |
| KANEBITSU_CLUSTER | cluster from the unlock context |
| KANEBITSU_NODE | node from the unlock context |
| KANEBITSU_KEY | key ID |
| KANEBITSU_SLOT | slot ID |
| KANEBITSU_ATTESTED | `true` or `false` |

The context values come from the client. When KANEBITSU_ATTESTED is `true` the quote covers all of them: the attestation key pins the node, the quote digest pins the key and slot, and the cluster matched the record. When it is `false` they are whatever the client sent. The webhook strips control characters from them. Treat them as untrusted text in the script anyway. A failing command is logged with the tail of its output and changes nothing else.

At most 4 commands run at once. Up to 64 more wait in a queue. When the queue is full, the webhook skips the command for that entry and logs a warning.

## Keyring chain

The webhook needs the newest verified record for attestation and approvals. It reads the chain from a file or fetches `GET /v1/chain` from every master over mTLS, and verifies it with `keyring.VerifyChain` against `bootstrapSigners`. Until some chain verifies, attested requests and approvals get 503.

`cluster` ties the webhook to one cluster. It refuses a chain with any record for another cluster before it verifies anything, so another cluster's chain never moves its generation file, even when the same admins sign both.

The generation file holds the newest generation the webhook verified and the SHA-256 of that record's body. The webhook refuses a chain that ends below that generation, which is a rollback, and a chain whose record at that generation has another hash, which is a fork. Either way it keeps the record it has, and it logs a fork at error level. A generation file from an older version holds only the number. The webhook accepts it and adds the hash on the next verify.

The webhook reads the chain at start. After that it reads it again for an attested recovery request or an approval when its record is 30 seconds old or more, or when the request fails the check against that record. Requests that arrive during a fetch wait for it and share its result. If the fetch fails or an older chain shows up, the webhook keeps the record it already verified.

On the masters, put the webhook's client certificate CN in `peerNames` so it may read the chain.

## Keys

`keyDir` holds the keys, one file each, in the tangd layout. A stock `/var/db/tang` directory works as is.

- `<thp>.jwk` is a P-521 signing key with `alg` ES512 and `key_ops` sign and verify, or a P-521 exchange key with `alg` ECMR and `key_ops` deriveKey. `<thp>` is the S256 JWK thumbprint.
- `<thp>.kem` is an ML-KEM-768 key, JSON with `kty` AKP, `alg` ML-KEM-768, the encapsulation key in `pub` and the 64-byte seed in `priv`. Here `<thp>` is the base64url SHA-256 of the encapsulation key, the value a tang slot pins in `kem`.
- A file name that starts with `.` is rotated out. The webhook stops advertising it but still answers recovery requests for it.

At start the webhook creates the directory if needed. An empty directory gets a new signing key, exchange key and ML-KEM key. A directory with no active ML-KEM key gets a new one, so a migrated tangd directory gains the post-quantum half on first start. The webhook logs every file it creates and the advertised signing thumbprints.

New keys go in as one set. The webhook writes them into `.kanebitsu-tmp` inside `keyDir`, syncs every file and the directory, and renames it to `.kanebitsu-new`. That rename commits the set. The webhook then moves each file into `keyDir` and removes `.kanebitsu-new`. If a start finds `.kanebitsu-tmp`, that set never committed, and the webhook deletes it. If it finds `.kanebitsu-new`, it finishes the moves. A crash at any point leaves a directory the next start can use.

A directory that has `.jwk` files but no advertised signing or exchange key fails at start, and so does one with an empty `.jwk` or `.kem` file. Only a manual edit leaves one behind.

To rotate, start the new keys, rename the old files to start with `.`, restart, and rewrap slots onto the new thumbprints. Delete a hidden key only after no slot uses it.

## Post-quantum

Classic Tang slots wrap with ECDH on P-521. A future quantum computer could open a copy of the keyring that someone kept, so a tang slot with a `kem` param is a hybrid. `Wrap` encapsulates to the pinned ML-KEM-768 key and seals the secret under `HKDF-SHA256(tang_key || mlkem_shared, info="kanebitsu tang hybrid v2")`. Opening it needs the Tang exchange and the ML-KEM decapsulation, both behind attestation and approval. The server returns the ML-KEM secret over the TLS link, so the tang slot refuses a `kem` param on an `http://` URL.

Get both pins with `kanebitsu webhook thumbprint URL`, then write the leaf as `tang:https://unlock.example/?thp=<signing thp>&kem=<kem thp>&attest=tpm`. A slot without `kem` stays classical and works with stock Tang.

## TLS

The webhook builds its TLS configs with the shared `github.com/patrickdk77/kanebitsu/pqtls` module. The listener and the client for the masters speak TLS 1.3 only, offer X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 as the only key exchanges, and refuse a peer whose certificate or chain has a key other than ML-DSA. The webhook does not start when `tls.cert` or `chain.tls.cert` holds an ECDSA or RSA certificate. `kanebitsu pki ca` and `kanebitsu pki issue` make ML-DSA-65 certificates.

`tls.clientAuth` decides which requests need a client certificate. The certificate must chain to `tls.ca` and have an ML-DSA key. An ECDSA or RSA client certificate fails the handshake, even when the `tls.ca` CA signed it.

| clientAuth | Needs a client certificate |
|---|---|
| `none` | nowhere. This is the default without `tls.ca`. |
| `admin` | on `/v1/pending` and `/v1/approve`, which answer 401 without one. This is the default with `tls.ca`. |
| `all` | on every endpoint, `/adv`, `/rec`, `/v1/challenge` and `/v1/kem` included. The handshake fails without one. |

Stock clevis cannot present an ML-DSA client certificate, so `clientAuth: all` locks it out.

`tls.adminNames` lists the certificate common names allowed on `/v1/pending` and `/v1/approve`. With `clientAuth: all`, `tls.clientNames` lists the names allowed on the other endpoints. Admin names pass there too, so an admin can run `kanebitsu webhook thumbprint` with an admin certificate in `webhook.cert`. A certificate that chains to `tls.ca` but carries a name not on the list gets 403. `clientAuth: admin` needs `adminNames`, and `clientAuth: all` needs both lists. `tls.ca` may hold several CA certificates. `clientAuth: all` needs that, because admin certificates and the plugins' certificates come from different CAs.

Give each role its own CA. The admin CA signs admin certificates and goes in `tls.ca`. The master CA signs the plugins' certificates and the webhook's chain fetch certificate. It goes in `chain.tls.ca`, and in `tls.ca` as well under `clientAuth: all`. The webhook CA signs the listener certificate and goes in the clients' `ca` settings, not in the webhook's own trust files. Node agent peers have a CA of their own, which belongs in none of the webhook's trust files. The CA check lets in every certificate its CA ever signed, so under one shared CA only the name lists stop a master or a node from listing and approving unlocks. [security.md](security.md#one-ca-per-role) lists which trust file holds each CA.

### Client settings

The KMS plugin's tang slot and the CLI keep TLS settings for each webhook, matched on scheme, host and port. The plugin reads them from `tang.servers` in `kms.yaml`, a list of entries with a `url` and the keys below. The CLI reads them from `webhook` in `cli.yaml`. Client certificates belong to one machine, so they never go into slot params or the keyring.

| Key | Meaning |
|---|---|
| ca | PEM file of CAs. The server's chain must verify against it, host name included. |
| serverCertSHA256 | SHA-256 of the server leaf certificate's DER, as hex. The client accepts exactly that leaf, whatever its chain, and still checks its validity dates. |
| cert, key | ML-DSA client certificate and key for mTLS. Without them the plugin sends no certificate, and the CLI presents its admin certificate from `tls.cert` on `webhook pending` and `webhook approve` but none on `webhook thumbprint`. |

With both `ca` and `serverCertSHA256` set, both checks must pass. With either one set, the server's certificate and chain must be ML-DSA, because the operator issues them. With neither, the client checks the chain against the system roots and the host name and accepts an ECDSA or RSA certificate, because public CAs do not issue ML-DSA certificates yet. A server without an entry follows that last rule. The slot's `kem` and `attest` params play no part in the choice. Whatever the settings, every link is TLS 1.3 with one of the three hybrid key exchanges, so a recorded session stays safe even when the certificate is classical. An entry for an `http://` URL may not set any of these keys.

`openssl x509 -in tls.crt -noout -fingerprint -sha256` prints the pin. Both clients take it as printed, with or without the `sha256 Fingerprint=` prefix, in upper or lower case, with colons, spaces or nothing between the bytes.

A hybrid slot pins the ML-KEM key in `kem`, and `Wrap` refuses any other key, whichever certificate rule the link used.

## Stock Tang

A classical tang slot (`attest=none`, no `kem`) reaches a stock Tang server in one of two ways.

- Plain `http://`. The McCallum-Relyea blinding protects the exchange without TLS. This is how clevis talks to Tang.
- `https://` through an endpoint that speaks TLS 1.3 with one of the three hybrid key exchanges. Its certificate may be ECDSA or RSA when it chains to the system roots and the client has no `ca` or `serverCertSHA256` for it. Either setting makes the client require ML-DSA. A proxy that offers only classical groups or only TLS 1.2 fails the handshake.

A hybrid slot refuses `http://`, because the webhook returns the ML-KEM shared secret in a response header and only TLS protects it there. Stock Tang has no ML-KEM key, so a slot for it never has `kem`.

Stock clevis talks to this webhook over plain `http://` with `attest: optional`. Over https, curl or clevis needs a TLS library with the hybrid groups and ML-DSA certificates, and `clientAuth` must not be `all`.

## Config

`/etc/kanebitsu/webhook.yaml`, or the path given with `-config`.

```yaml
cluster: prod-east
listen: ":8443"
tls:
  cert: /etc/kanebitsu-webhook/tls.crt
  key: /etc/kanebitsu-webhook/tls.key
  ca: /etc/kanebitsu-webhook/admin-ca.crt
  clientAuth: admin
  adminNames: [alice-laptop, bob-laptop]
keyDir: /var/lib/kanebitsu-webhook/keys
generationFile: /var/lib/kanebitsu-webhook/generation
chain:
  masters:
    - https://m1.example:9443
    - https://m2.example:9443
  tls:
    cert: /etc/kanebitsu-webhook/peer.crt
    key: /etc/kanebitsu-webhook/peer.key
    ca: /etc/kanebitsu-webhook/master-ca.crt
bootstrapSigners:
  threshold: 2
  keys:
    - id: alice
      type: mldsa
      alg: ML-DSA-65
      public: "..."
    - id: ops-kms
      type: awskms
      alg: ML_DSA_SHAKE_256
      keyArn: arn:aws:kms:us-east-1:111122223333:key/abcd
      public: MIIHsjALBglghkgBZQMEAxIDggehA...
approval: manual
attest: required
hold: 10m
notify: ["/usr/local/bin/page-oncall", "--team", "security"]
expectedPCRs:
  7: 3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969
```

| Key | Default | Meaning |
|---|---|---|
| cluster | required | Cluster name, the same as `cluster` in every master's kms.yaml. Every record of the chain must carry it. |
| listen | `:8443` | listen address |
| tls.cert, tls.key | none | ML-DSA server certificate. Without them the webhook serves plain HTTP. |
| tls.ca | none | CA for client certificates |
| tls.clientAuth | `admin` with `tls.ca`, else `none` | `none`, `admin` or `all`, as described under TLS. `admin` and `all` need `tls.ca`. |
| tls.adminNames | none | Client certificate common names allowed on `/v1/pending` and `/v1/approve`, and with `clientAuth: all` on every endpoint. Required with `admin` and `all`. |
| tls.clientNames | none | Common names allowed on `/adv`, `/rec`, `/v1/challenge` and `/v1/kem` with `clientAuth: all`, for example the plugins' node certificates. Required with `all` and refused otherwise. |
| keyDir | `/var/lib/kanebitsu-webhook/keys` | key directory |
| generationFile | `/var/lib/kanebitsu-webhook/generation` | newest verified generation and the SHA-256 of that record |
| chain.file | none | chain file, either `{"chain": [...]}` or a bare JSON array of signed records |
| chain.masters | none | master base URLs. Set exactly one of `file` and `masters`. |
| chain.tls | none | ML-DSA client certificate, key and CA for the masters. Required with `masters`. |
| bootstrapSigners | none | `api.SignerSet` that record 1 must satisfy. Build it from ML-DSA keys, either `mldsa` key files or awskms and gcpkms ML-DSA keys. `kanebitsu signer pubkey` prints each entry. The webhook does not start when an entry fails to parse, for example an `mldsa` entry without `alg: ML-DSA-65`. |
| approval | `manual` | `manual` or `auto` |
| attest | `required` | `required` or `optional` |
| hold | `10m` | how long a request waits for a decision |
| notify | off | argv of the notify command |
| expectedPCRs | none | PCR index (0 to 23) mapped to the SHA-256 value that PCR must hold in every quote, as hex with an optional `0x` prefix. It applies to every node. |

Every PCR in `expectedPCRs` must be in the quote, so list only PCRs that the plugins quote through `tpm.pcrs` in `kms.yaml`. The webhook reads these keys and values as written, so a value of 64 zeros needs no quotes.

Unknown keys are an error, so a typo fails at start instead of being ignored.

## Running it

```
kanebitsu-webhook -config /etc/kanebitsu/webhook.yaml
```

To run it in Kubernetes, [webhook-deploy.md](webhook-deploy.md) describes the manifests in `deploy/webhook/`.

The server stops on SIGINT or SIGTERM. It sets no write timeout, because a held request stays open for up to `hold`. Put any proxy in front with a longer read timeout than `hold`, or the proxy cuts held requests off. The KMS plugin's `tang.wait` should also be longer than `hold`. The tang slot defaults to 11 minutes.
