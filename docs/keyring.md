# keyring

The keyring package is the record format and key logic shared by the KMS plugin, the webhook and the CLI. It has no binary and no config file. This page covers what you see through those tools: policy expressions, slot and node IDs, how records chain, which signer keys work, and the generation file.

## Records and the chain

Every change to the keyring is a new record. A record is the JSON of the whole state. Tools keep the signed bytes exactly as signed and never re-encode a record before checking it.

- Record 1 has generation 1 and no parent. Record n has generation n, and its `parent` is the lowercase hex SHA-256 of record n-1's body.
- Record n needs valid signatures from `threshold` distinct signers in record n-1's signer set. Record 1 is checked against the bootstrap signers in the tool's config. To rotate signers, write the new set into a record and have the old set sign it.
- Signatures from signers outside the set don't count, and neither does a second signature from the same signer. Two entries in one signer set may not share a public key, so one person can't count twice. The check compares the key itself, whatever the entry's type or encoding, so one ML-DSA key listed as `mldsa` and as `gcpkms`, or one P-256 key listed as `ssh` and as `awskms`, is refused.
- The verifier also refuses a record whose content is broken: a format other than 1, a cluster that differs from record 1, a signer set whose threshold is below 1 or above its key count, two keys with one ID, two active keys, an archived key that still has a policy, or a staged, active or retiring key without one.
- Once the chain checks out, its newest generation goes to the generation store. If the store already holds a larger number, verification fails with a rollback error and the store keeps its value.

## Signer keys

Build signer sets from ML-DSA keys. A future quantum computer could derive a classical signer's private key from its public key, and with that key it could sign a record that weakens the policy. Azure Key Vault and OpenSSH have no ML-DSA keys, so `azurekv` and `ssh` signers stay classical.

Signers sign records under the namespace `kanebitsu-record-v1` and webhook approvals under `kanebitsu-approval-v1`. `public` is an authorized_keys line for `ssh` and base64 DER SubjectPublicKeyInfo for the classical cloud algorithms. ML-DSA keys have their own table below.

An `ssh` signature is the binary sshsig blob from PROTOCOL.sshsig with hash sha512. A sha256 sshsig is refused.

Classical cloud signers sign a digest. The digest is the algorithm's hash over `namespace + "\x00" + body`, and the cloud service signs it as a digest.

| Type | `alg` | Key | ECDSA signature encoding |
|---|---|---|---|
| `awskms` | `ECDSA_SHA_256`, `ECDSA_SHA_384`, `RSASSA_PSS_SHA_256` | P-256, P-384, RSA of 2048 bits or more | ASN.1 DER |
| `gcpkms` | `EC_SIGN_P256_SHA256`, `EC_SIGN_P384_SHA384`, `RSA_SIGN_PSS_2048_SHA256`, `RSA_SIGN_PSS_3072_SHA256`, `RSA_SIGN_PSS_4096_SHA256` | P-256, P-384, RSA of exactly the named size | ASN.1 DER |
| `azurekv` | `ES256`, `ES384`, `PS256` | P-256, P-384, RSA of 2048 bits or more | raw `r \|\| s`, fixed width |

RSA-PSS uses a salt as long as the hash. Verification never calls a cloud API. A signer set entry whose key type or curve doesn't match its `alg` makes the whole record invalid, even before that signer signs anything.

### ML-DSA signers

An ML-DSA signer signs `SHA-512(namespace + "\x00" + body)` as its message, with an empty context. That is pure ML-DSA from FIPS 204, not the HashML-DSA pre-hash variant. The 64-byte message fits every KMS.

| Type | `alg` | Key | `public` |
|---|---|---|---|
| `mldsa` | `ML-DSA-65` | local ML-DSA-65 key file | raw public key |
| `awskms` | `ML_DSA_SHAKE_256` | key spec `ML_DSA_65`, signed with MessageType `RAW` | DER SubjectPublicKeyInfo |
| `gcpkms` | `PQ_SIGN_ML_DSA_44`, `PQ_SIGN_ML_DSA_65`, `PQ_SIGN_ML_DSA_87` | key with the same algorithm, signed through the `data` field | DER SubjectPublicKeyInfo or raw public key |

`public` is base64 in every row. A raw key is the FIPS 204 encoding, 1312, 1952 or 2592 bytes for ML-DSA-44, 65 and 87.

AWS GetPublicKey returns DER SubjectPublicKeyInfo for ML-DSA keys, the same as for every other key. Cloud KMS GetPublicKey needs `public_key_format` for ML-DSA keys. `DER` returns SubjectPublicKeyInfo, `PEM` returns it in a PEM block, and `NIST_PQC` returns the raw key. All three work. Base64 the DER or raw bytes, or take the base64 body of the PEM block without its header lines and line breaks.

The key's parameter set must match `alg`, so an ML-DSA-87 key under `PQ_SIGN_ML_DSA_65` makes the signer set invalid. Cloud KMS keys with an `_EXTERNAL_MU` algorithm don't work. One gcpkms key listed twice, once in each encoding, counts as two signers sharing one public key and is refused.

## Policy expressions

```
policy := group | leaf
group  := INT "of" "[" policy { "," policy } "]"
leaf   := TYPE ":" VALUE
```

Whitespace may sit between any two tokens. A group needs `1 <= t <= children`. VALUE runs to the next `,` or `]` outside brackets, so an IPv6 URL like `tang:https://[2001:db8::1]:8080/?thp=X` parses. VALUE may not hold whitespace, control characters or non-ASCII characters. Groups nest at most 32 deep.

| Leaf | Stored params | Checks |
|---|---|---|
| `tpm:NODE` | `node`, `pub` from that node's `tpmWrapPub` in the record, and `kem` from its `tpmKemPub` when the node has one | NODE must be in the record's node list and use only letters, digits, `-`, `.` and `_` |
| `awskms:KEY_ARN` | `keyArn` | none |
| `gcpkms:KEY_NAME` | `keyName` | `projects/P/locations/L/keyRings/R/cryptoKeys/K` |
| `azurekv:KEY_ID` | `keyId` | `https://VAULT.vault.azure.net/keys/NAME/VERSION`, with a version |
| `tang:URL` | `url`, `thp`, `kem`, `attest` | http or https with a host. `thp`, `kem` and `attest` come out of the query string. `kem` pins the SHA-256 of the webhook's ML-KEM-768 key, and a slot without it stays classical. `attest` is `tpm` or `none` and defaults to `tpm` |
| `age:RECIPIENT` | `recipient` | an `age1pq1...` post-quantum recipient or an `age1NAME1...` plugin recipient. An X25519 recipient, `age1...` without a plugin name, is refused because it is not post-quantum. Record checks still accept X25519 age slots already in a record, and those slots still open |
| `password:NAME` | `name` | same characters as a node name |

Example:

```
1 of [2 of [1 of [tpm:m1, tpm:m2, tpm:m3], tang:https://unlock.example/?thp=AbC&attest=tpm],
      awskms:arn:aws:kms:us-east-1:111122223333:key/abcd,
      2 of [age:age1pq1aaa, age:age1pq1bbb, age:age1pq1ccc]]
```

Printing a stored policy gives the same tree back. Tang URLs come back with `thp`, `kem` and `attest` in the query string, in sorted order.

A slot's params are copied when the slot is made. A `tpm` slot made before its node had an ML-KEM key stays RSA-only until you remove it and add it again.

### Node IDs and slot IDs

The root node is `r` and its children are `r.0`, `r.1` and so on. A child's number is also its share index, so IDs never change. Removing a slot leaves a gap. The group stores the next free number as `nextIndex`, and adding or removing a slot keeps it one past the highest number the group has used. A slot added later takes that number, so it never reuses a removed slot's number or share. A group without `nextIndex`, as in records written before the field existed, falls back to one more than the highest number under it.

Slot IDs are unique within a key. They are `tpm-<node>`, `password-<name>`, and `<type>-<n>` for the rest. `n` counts per type from 0 in tree order, so the example above gives `tang-0`, `awskms-0`, `age-0`, `age-1` and `age-2`. A slot added later gets one more than the highest `n` in use for its type. A second `tpm` slot for one node, or a second password with one name, is refused.

## How slots open the key

K is the 32-byte root key. Shares are edwards25519 scalars. That field is about 2^252, too small for 32 arbitrary bytes, so the root holds a random field element s and K is `HKDF-SHA256(s, info="kanebitsu root v1")`. Each group splits its secret with Shamir sharing, and each child gets one share. Under a 1-of group every child gets the group secret itself. Every leaf wraps its 32-byte share.

A group's polynomial comes from its secret and its node ID. That lets an unlocked key add a slot under any group, including groups the unlock never opened, and existing slots stay as they are.

Removing a slot does not revoke it. Whoever kept that slot's secret still holds a valid share of the same key. To revoke a slot for real, stage a new key, activate it, and archive the old one.

Unlock tries a group's children in stored order and stops once t of them open. It reports the slots that went into K, plus an error for each slot or group that failed. An age or password slot without operator input shows up as pending, with its wrapped bytes, so an admin can decrypt an age slot on their own machine and send the secret. Before K is used, unlock compares `HMAC-SHA256(K, "kanebitsu check v1\x00" + ID)` with the stored check value. A mismatch fails the unlock. If t shares open but disagree, for example because an operator sent the wrong age secret, that group fails and unlock moves on to the next child of its parent.

## Encryption with K

- Seal and Open use AES-256-GCM with a key from `HKDF-SHA256(K, info="kanebitsu seal v1")` and a random 12-byte nonce. The output is `nonce || ciphertext`.
- Archiving seals the old K under the active key with `HKDF-SHA256(K_active, info="kanebitsu archive v1")` and AAD `"kanebitsu-archive-v1\x00" + cluster + "\x00" + oldID`. `wrappedBy` names the active key. Unarchive checks the old key's check value too.

## Approvals

An approval is the JSON of `{id, decision, expires, cluster, requestHash}` signed by the newest record's signer threshold. The keyring checks the signatures, that `id` is set, and that `decision` is `approve` or `deny`. The webhook checks `expires`, and that `cluster` and `requestHash` match the pending request.

## Generation file

The file generation store keeps one decimal number and a newline, mode 0600. Each write goes to a temp file in the same directory, then fsync, rename, and an fsync of the directory. It refuses to store a smaller number than it holds. If the file is unreadable or holds anything but a number, loads and stores both fail rather than start again at 0.

Deleting the file turns rollback protection off until the next chain is verified. Only do that when you start a new chain.
