# slots/soft

This package holds the unlock methods that need no TPM. It has slots for AWS KMS, Google Cloud KMS, Azure Key Vault and Managed HSM, age and passwords. It also has record signers for a local ML-DSA key file and for the three cloud key services. The KMS plugin `kanebitsu-kms` uses the slots to wrap and unwrap shares of the root key K. The admin CLI uses the signers and `AgeDecrypt`. The package has no binary and no config file. Its settings live in `kms.yaml`, `cli.yaml` and the policy expression.

Every slot binds its ciphertext to the cluster name, the key ID and the slot ID. A wrapped share copied into another slot, key or cluster will not open.

## Post-quantum choices

Every master and every backup holds a copy of the keyring. Whoever keeps a copy can open a slot wrapped with classical public-key crypto on the day that crypto breaks, and they can wait years. For new keys, pick these:

- age slots with `age1pq1...` recipients, which combine ML-KEM-768 with X25519.
- azurekv slots on a 256-bit AES key in Azure Managed HSM. The slot then uses A256GCM, which is symmetric.
- Signers with ML-DSA keys, from a local key file, AWS KMS or Cloud KMS. Build signer sets from them.

awskms, gcpkms and password slots are symmetric already and need nothing new.

## Cloud credentials

Each cloud client uses its SDK's default credential chain and nothing else:

| Cloud | Chain |
|---|---|
| AWS | SDK default chain. Region from `awskms.region` in `kms.yaml`. An empty region leaves the choice to the SDK, which reads `AWS_REGION` and the shared config. |
| GCP | Application Default Credentials |
| Azure | `azidentity.DefaultAzureCredential` |

On masters outside a cloud, set up federation outside kanebitsu. For AWS that is IAM Roles Anywhere through `credential_process` in the shared config of the user the service runs as. For GCP it is a workload identity federation credential file named by `GOOGLE_APPLICATION_CREDENTIALS`. For Azure it is workload identity federation through the `AZURE_*` environment variables that `DefaultAzureCredential` reads. Don't use long-lived keys.

## awskms slot

Policy leaf `awskms:KEY_ARN`. The slot stores the ARN as `params.keyArn`. Use a symmetric key, key spec `SYMMETRIC_DEFAULT`.

Wrap calls KMS `Encrypt` on that key. Unwrap calls `Decrypt` with the key ID set, so KMS refuses a blob made under another key. Both send this encryption context:

| Key | Value |
|---|---|
| `kanebitsu:cluster` | cluster name |
| `kanebitsu:key` | key ID, for example `k20261221-3fa9c1d2` |
| `kanebitsu:slot` | slot ID, for example `awskms-3` |

The wrapped bytes are the `CiphertextBlob` exactly as KMS returns it.

The node that handles a `stage` or `add-slot` proposal needs `kms:Encrypt`. Every node that unlocks needs `kms:Decrypt`. The condition key `kms:EncryptionContext:kanebitsu:cluster` pins a policy to one cluster:

```json
{
  "Effect": "Allow",
  "Action": ["kms:Encrypt", "kms:Decrypt"],
  "Resource": "arn:aws:kms:us-east-1:111122223333:key/abcd",
  "Condition": {"StringEquals": {"kms:EncryptionContext:kanebitsu:cluster": "prod-1"}}
}
```

## gcpkms slot

Policy leaf `gcpkms:KEY_NAME`, stored as `params.keyName`. The name has the form `projects/P/locations/L/keyRings/R/cryptoKeys/K`. Use a key with purpose `ENCRYPT_DECRYPT`.

Wrap calls Cloud KMS `Encrypt` with the slot AAD as `additionalAuthenticatedData`. Unwrap calls `Decrypt` on the same key name with the same AAD. Every request carries CRC32C checksums, and the client rejects a response whose checksums don't match. The wrapped bytes are the ciphertext as Cloud KMS returns it. Rotating the key's primary version doesn't break old slots, because Cloud KMS finds the version from the ciphertext.

Nodes need `roles/cloudkms.cryptoKeyEncrypterDecrypter` on the key.

## azurekv slot

Policy leaf `azurekv:KEY_ID`, stored as `params.keyId`. The ID must be a versioned key URL. That is `https://VAULT.vault.azure.net/keys/NAME/VERSION` for Key Vault and `https://HSM.managedhsm.azure.net/keys/NAME/VERSION` for Managed HSM. The slot rejects an ID without a version, because unwrap must reach the same key version that wrapped.

Wrap first reads the key with `get` and picks the algorithm from the key type:

| Key type | Service | Call | Post-quantum |
|---|---|---|---|
| `oct-HSM`, 256-bit AES | Managed HSM | `encrypt` with A256GCM | yes |
| `RSA`, `RSA-HSM` | Key Vault or Managed HSM | `wrapKey` with RSA-OAEP-256 | no |

Any other key type fails the wrap. Use a Managed HSM AES key for new slots. Standard Key Vault has only RSA and EC keys, so RSA-OAEP-256 stays for clusters without a Managed HSM.

For AES, create a 256-bit `oct-HSM` key whose operations include `encrypt` and `decrypt`. The slot sends the share as the plaintext and the slot AAD as `aad`. Managed HSM picks the 12-byte IV and returns it with the 16-byte tag. Unwrap calls `decrypt` with the IV, the tag and the AAD, so the HSM itself refuses a blob moved to another slot.

For RSA, the call takes no AAD, so the slot wraps `uint16be(len(aad)) || aad || share` and checks the AAD after `unwrapKey`. RSA-OAEP-256 limits the plaintext to 190 bytes on a 2048-bit key. A 32-byte share with its AAD takes 72 bytes plus the length of the cluster name and slot ID, so only a very long cluster name would hit the limit.

The first byte of the wrapped bytes names the algorithm:

| First byte | Layout |
|---|---|
| `0x01` | `0x01 \|\| RSA-OAEP-256 ciphertext` |
| `0x02` | `0x02 \|\| IV (12 bytes) \|\| tag (16 bytes) \|\| ciphertext` |

Unwrap refuses a blob that starts with any other byte. With AES, a 32-byte share makes a 61-byte blob. Unwrap reads only the wrapped bytes and makes no `get` call.

Permissions:

- Key Vault. Nodes need the `Key Vault Crypto User` role on the vault or key, or an access policy granting `wrapKey`, `unwrapKey` and `get`.
- Managed HSM. Nodes need a local RBAC role assignment that grants `get`, `encrypt` and `decrypt` on the key.

The node that wraps needs `get` in both cases, because it reads the key type.

## Signers

An admin can sign records and approvals with an ML-DSA key file or a cloud key instead of an ssh key. Build signer sets from ML-DSA keys. Every record carries the signers' public keys. If someone can later derive a classical private key from its public key, they can sign a new record with a weaker policy. Azure Key Vault and OpenSSH have no ML-DSA keys, so `azurekv` and `ssh` signers stay classical.

The namespace is `kanebitsu-record-v1` for records and `kanebitsu-approval-v1` for approvals. ECDSA and RSA-PSS signers hash `namespace + "\x00" + message` with the algorithm's hash and have the cloud sign that digest. ML-DSA signers sign `SHA-512(namespace + "\x00" + message)` as the message, with an empty context. That keeps the message at 64 bytes for every KMS. Verifiers check the signature locally against the public key in the signer set and never call a cloud.

| Signer type | Key | `alg` | ECDSA signature bytes |
|---|---|---|---|
| `mldsa` | local ML-DSA-65 key file | `ML-DSA-65` | |
| `awskms` | `ML_DSA_65` | `ML_DSA_SHAKE_256` | |
| `awskms` | `ECC_NIST_P256` | `ECDSA_SHA_256` | ASN.1 DER |
| `awskms` | `ECC_NIST_P384` | `ECDSA_SHA_384` | ASN.1 DER |
| `awskms` | `RSA_2048`, `RSA_3072`, `RSA_4096` | `RSASSA_PSS_SHA_256` | |
| `gcpkms` | key version with the same algorithm | `PQ_SIGN_ML_DSA_65`, `PQ_SIGN_ML_DSA_44`, `PQ_SIGN_ML_DSA_87` | |
| `gcpkms` | key version with the same algorithm | `EC_SIGN_P256_SHA256`, `EC_SIGN_P384_SHA384`, `RSA_SIGN_PSS_2048_SHA256`, `RSA_SIGN_PSS_3072_SHA256`, `RSA_SIGN_PSS_4096_SHA256` | ASN.1 DER |
| `azurekv` | EC P-256, EC P-384, RSA | `ES256`, `ES384`, `PS256` | raw `r \|\| s`, as Key Vault returns it |

RSA-PSS signatures use a salt as long as the hash on all three clouds. The AWS signer calls `Sign` with `MessageType=RAW` for ML-DSA and `MessageType=DIGEST` for the rest. The GCP signer calls `AsymmetricSign` with the message in `data` for ML-DSA and in `digest` for the rest, and checks the CRC32C values. The Azure signer calls `sign` on the versioned key ID. Don't use the GCP `_EXTERNAL_MU` algorithms. The signer doesn't accept them.

Permissions:

- AWS needs `kms:Sign`, plus `kms:GetPublicKey` to build the signer set entry.
- GCP needs `roles/cloudkms.signerVerifier` on the key version, or `roles/cloudkms.signer` plus `roles/cloudkms.publicKeyViewer`.
- Azure needs `Key Vault Crypto User`, or an access policy with `sign` and `get`.

A signer set entry has `type`, `alg` and `public`. For `mldsa`, `public` is the base64 raw ML-DSA-65 public key, 1952 bytes before encoding. For the clouds it is the base64 DER SubjectPublicKeyInfo of the key, ML-DSA keys included. Cloud KMS returns an ML-DSA public key only in a format the caller names, so the client asks for the raw `NIST_PQC` form and builds the SubjectPublicKeyInfo itself. AWS entries put the ARN in `keyArn`. GCP entries put the key version name, `projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/N`, in `keyName`. Azure entries put the versioned key URL in `keyName`. `kanebitsu signer pubkey` prints the entry for the configured signer.

### ML-DSA key file

`GenerateMLDSAKey(path)` makes an ML-DSA-65 key, writes it to a new file with mode 0600 and returns the public key. It refuses to overwrite a file that exists. The file holds one PEM `PRIVATE KEY` block, PKCS#8 in the seed-only form from RFC 9881, so the only secret in it is the 32-byte seed. OpenSSL 3.5 writes the same form with `-provparam ml-dsa.output_formats=seed-only`. `NewMLDSASigner(id, path)` loads the file and accepts only ML-DSA-65. `MLDSAPublicKey(path)` returns the base64 public key for the signer set entry.

Keep the file on the admin's own machine, never on a master. Anyone who can read it can sign as that admin.

## age slot

Policy leaf `age:RECIPIENT`, stored as `params.recipient`. The slot wraps to two kinds of recipient:

- native post-quantum hybrid recipients, `age1pq1...`, the kind `age-keygen` from age 1.4.0 makes by default
- plugin recipients, `age1NAME1...`, for example `age1yubikey1...` from age-plugin-yubikey

A native X25519 recipient, `age1...` without a plugin name, is not post-quantum, and kanebitsu refuses it for a new slot with `X25519 age recipients (age1...) are not post-quantum: use an age1pq1 recipient`. The keyring's policy parser refuses it first. `kanebitsu init`, `key stage` and `slot add` stop before they send the proposal, the plugin answers such a proposal with 400, and `record sign` refuses a record that adds one. The slot's wrap refuses it as well. An age slot already wrapped to an X25519 recipient still opens, because `AgeDecrypt` still reads `AGE-SECRET-KEY-1...` identities.

Plugin recipients are classical, and age-plugin-yubikey is one of them. If an admin needs a hardware token, put its slot in a group that also needs a post-quantum slot, so breaking the classical one alone opens nothing.

Wrap encrypts `uint16be(len(aad)) || aad || share` to the recipient. The wrapped bytes are a binary age file without armor. A plugin recipient runs `age-plugin-NAME` from `PATH` on the node that handles the proposal, so install the plugin binary on every master before you stage a key or add a slot that uses one. age-plugin-yubikey wraps without the token present. A plugin that asks for input during wrap fails, because the service has no terminal.

The KMS plugin can't open an age slot itself. It lists the slot under `pending` in `/v1/status` with the wrapped bytes. An admin decrypts it on their own machine:

```
kanebitsu unlock --key k20261221-3fa9c1d2 --slot age-4 --identity ~/.config/age/yubikey.txt
```

The CLI calls `AgeDecrypt`. It reads each identity file, decrypts, checks that the AAD inside the plaintext names this cluster, key and slot, and returns only the share. The CLI sends the share to the plugin. The plugin takes the share as given and relies on the key's check value to catch a wrong one.

Identity files use the age format, one identity per line, with `#` comments and blank lines skipped. A line can be `AGE-SECRET-KEY-1...`, `AGE-SECRET-KEY-PQ-1...` or `AGE-PLUGIN-NAME-1...`. A plugin identity runs `age-plugin-NAME` on the admin's machine, which prompts on the terminal for PINs and touches. Passphrase-encrypted identity files and ssh keys don't work.

## password slot

Policy leaf `password:NAME`, stored as `params.name`. The passphrase never goes into the record. `kanebitsu key stage` prompts for it and sends it with the proposal. `kanebitsu unlock` prompts for it and sends it with the unlock request.

Wrap derives a 32-byte key with Argon2id using t=3, m=65536 KiB, p=4 and a fresh 16-byte salt. It then seals the share with AES-256-GCM, a random nonce and the slot AAD. Wrapped layout:

| Bytes | Field |
|---|---|
| 1 | version, 1 |
| 4 | t, big endian |
| 4 | m in KiB, big endian |
| 1 | p |
| 16 | salt |
| 12 | nonce |
| rest | ciphertext and 16-byte GCM tag |

Unwrap reads t, m and p from the blob, so a later version can raise them without breaking old slots. Each wrap or unwrap needs 64 MiB of memory. A wrong passphrase and a damaged blob give the same error. Without a passphrase, wrap and unwrap return `ErrOperatorRequired`, and the plugin lists the slot under `pending`.

## Tests

`go test ./...` in `slots/soft` runs everything against in-memory fakes. No test calls a cloud. The age plugin test installs the test binary itself as `age-plugin-kanebitsutest` in a temporary `PATH` directory.

To test a real hardware plugin such as age-plugin-yubikey, set `KANEBITSU_TEST_AGE_PLUGIN_RECIPIENT` to its recipient and `KANEBITSU_TEST_AGE_PLUGIN_IDENTITY` to its identity file path. The test skips when either is unset.
