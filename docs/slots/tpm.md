# slots/tpm

The tpm package gives each control-plane node keys that live in its TPM. kanebitsu uses them to wrap secrets that only that node can open, to prove that an unlock request came from that node, and to tie the record generation to a TPM counter so an old chain can't be replayed.

## Keys

The first Open creates three objects under the owner hierarchy's storage key:

- an RSA-2048 decryption key whose only scheme is OAEP with SHA-256
- an ECC P-256 restricted signing key, the attestation key or AK, which signs with ECDSA and SHA-256
- a sealed data object holding the 64-byte seed of an ML-KEM-768 key pair

All three have fixedTPM and fixedParent set. The private halves of the RSA key and the AK never leave the TPM. Open generates the ML-KEM pair in memory with Go's `crypto/mlkem` and hands the seed to TPM2_Create in a salted session with command parameter encryption. The TPM wraps the sealed object with a symmetric key derived from the storage key's seed, so no public-key algorithm guards it. The storage key comes from the TCG ECC P-256 SRK template, and every Open recreates it with TPM2_CreatePrimary. That only works when the owner hierarchy has an empty password, which is the default.

Open writes the three blobs and the ML-KEM encapsulation key to `tpm-keys.json` in the state directory with mode 0600. A restart loads the same blobs, so `NodeInfo` returns the same public keys every time. The TPM encrypts the blobs under its storage key, and copying the file to another machine does not copy the keys.

A `tpm-keys.json` written before the hybrid slot existed has no ML-KEM key. The next Open generates one, seals it under the RSA key's policy, and rewrites the file. The RSA key and the AK stay as they were, so `TPMWrapPub` and `TPMAKPub` don't change and `TPMKEMPub` shows up.

`NodeInfo` holds the node name and three public keys. `TPMWrapPub` is the decryption key and `TPMAKPub` the attestation key, both base64 DER SubjectPublicKeyInfo. `TPMKEMPub` is the 1184-byte ML-KEM-768 encapsulation key in base64. `kanebitsu node add` copies this into the record, and the keyring copies `TPMKEMPub` into the `kem` param of the node's tpm slots. A node whose NodeInfo in the record has no `TPMKEMPub` keeps getting version 1 slots.

## Config

| Field | Default | Meaning |
|---|---|---|
| `Device` | `/dev/tpmrm0` | TPM device. Use the kernel resource manager device so kanebitsu can share the TPM with other programs. |
| `StateDir` | required | Directory that holds `tpm-keys.json` and the generation files. |
| `Node` | required | This node's name, the same name `tpm:NODE` policy leaves use. |
| `PCRs` | none | SHA-256 PCR indexes from 0 to 23. Binds the decryption key and the sealed ML-KEM seed, and sets what Attest quotes. |

`GenerationStore` takes the NV index of the counter. 0 picks `0x01805357`.

The kms plugin fills these from `tpm.device`, `tpm.pcrs` and `tpm.nvIndex` in `kms.yaml`, and passes its own `stateDir`.

## Wrapping

Wrap is pure Go and needs no TPM, so any machine can wrap a secret for any node from the `pub` and `kem` params of a `tpm` slot. Unwrap works only on the node named in the `node` param. Everywhere else it returns `api.ErrNotThisNode`. `PublicSlot()` always returns that error from Unwrap, which suits machines that wrap but never unwrap.

The params pick the format. With a `kem` param Wrap writes version 2, the hybrid. Without one it writes version 1, RSA only. Unwrap reads both. If `pub` or `kem` doesn't match this node's keys, Unwrap fails with a plain error before it touches the TPM.

### Version 2, hybrid

Wrap draws a random 32-byte value and encrypts it with RSA-OAEP to `pub`. It encapsulates to the ML-KEM key in `kem`, which yields a 32-byte shared secret and a 1088-byte ciphertext. The AES-256-GCM key is `HKDF-SHA256(rsa_value || mlkem_shared, info="kanebitsu tpm hybrid v2")` with no salt, and GCM seals the secret with the slot AAD. The wrapped bytes are:

```
0x02 || RSA-OAEP ciphertext (256) || ML-KEM ciphertext (1088) || GCM nonce (12) || GCM ciphertext and tag
```

Unwrap unseals the ML-KEM seed, decapsulates, runs TPM2_RSA_Decrypt for the RSA value, derives the key and opens the GCM ciphertext. Both halves go into the key. Someone who kept a copy of the keyring and can later break RSA still needs the ML-KEM shared secret, and that takes either this node's TPM or a break of ML-KEM.

### Version 1

A version 1 wrapped secret is one version byte, 1, followed by the 256-byte RSA-OAEP ciphertext of the secret itself. Slots wrapped before the hybrid existed keep working.

### OAEP label

Both versions use the same OAEP label, SHA-256 of the slot AAD followed by a single zero byte. That label exists because TPM2_RSA_Decrypt has three rules for labels:

1. It rejects a label whose last byte is not zero with TPM_RC_VALUE.
2. It hashes the label with that zero byte included, so the Go side has to include it too.
3. It refuses a label longer than a TPMT_HA. That is 34, 50 or 66 bytes, depending on the largest hash the TPM supports.

A slot AAD is 42 bytes plus the cluster name and the node name. With the zero byte, almost any real names push it past 50 bytes, and longer names past 66. A 32-byte digest plus the zero byte fits on every TPM. `TestOAEPLabelRules` checks all three rules against the simulator.

Unwrap runs TPM2_RSA_Decrypt and TPM2_Unseal in sessions salted to the storage key, with AES-128-CFB response encryption. The RSA output and the ML-KEM seed never cross the TPM bus in the clear.

## PCR binding

With `PCRs` set, the decryption key and the sealed ML-KEM seed get a PolicyPCR policy over the values those PCRs hold when Open creates the keys. Unwrap then works only while the PCRs still hold those values. Neither object accepts a password or HMAC session, so nobody can skip the policy. PCR 7, for example, changes when the Secure Boot configuration changes, such as a db or dbx update. After that the node's tpm slots stop opening until an admin adds a slot wrapped to new keys. Every policy that uses PCR-bound tpm slots needs another way to unlock that doesn't depend on this node's TPM.

When Open adds an ML-KEM key to an older state file, it copies the RSA key's policy digest instead of reading the PCRs again. Both objects open under the same PCR values, even if the PCRs changed between the two.

The binding is fixed when Open creates the keys. If `PCRs` in the config differs from the list stored next to the keys, Open fails. To change it, move `tpm-keys.json` away, restart, and add the node again with its new NodeInfo.

## Attestation

`Attester().Attest(nonce)` runs TPM2_Quote with the attestation key over the configured PCRs, with qualifying data SHA-256(nonce). The attestation carries:

- `Quote`, the TPMS_ATTEST bytes the TPM signed
- `Sig`, the ECDSA signature in ASN.1 DER, which any ECDSA library can check against `TPMAKPub`
- `PCRs`, the SHA-256 value of each quoted PCR, with `PCRAlg` set to `sha256`

Without configured PCRs the quote covers no PCRs. It still proves that this node's TPM signed this nonce.

`NewVerifier()` checks an attestation in pure Go. It compares the node name, checks the signature against `TPMAKPub`, then checks the TPM_GENERATED magic, the quote type, the qualifying data against the nonce, and the quoted PCR digest against the PCR values in the attestation. `NewVerifierWithConfig(VerifierConfig{ExpectedPCRs: ...})` also requires every listed PCR to be in the quote with exactly the listed value.

## Generation store

`GenerationStore(nvIndex)` keeps the newest accepted record generation in a file in the state directory named `tpm-nv-<index>.json`, with the index as 8 hex digits. The default index gives `tpm-nv-01805357.json`. The file holds the generation and the value of the TPM NV counter at that index. The counter shows whether the file is the newest one.

- `Load` returns the file's generation, or 0 when there is no file and the counter has never been incremented.
- `Store(g)` returns `api.ErrRollback` when g is below the file's generation and does nothing when g equals it. For a higher g it writes the new generation and the live counter value plus one to a temporary file, fsyncs it, renames it over the old file, and then increments the counter once. The first Store on an index works the other way round, because a fresh counter's first value is unknown until the TPM increments it. That Store increments first and then writes the file.
- `Load` and `Store` both refuse with an error that wraps `api.ErrRollback` when the file's counter differs from the live counter. A missing file next to a counter that has a value counts as a mismatch, and so does a file next to a counter that was never incremented.
- A file counter exactly one above the live counter is not a mismatch. It means a Store wrote its file and stopped before the increment, and the next `Load` or `Store` finishes the increment. An old copy of the file can never hold a counter above the live one, so this leaves the restore check as strong as before.

The first Store that needs an increment defines the index as an 8-byte counter with authread, authwrite and an empty auth value. Store refuses an index that already exists with other attributes.

The counter doesn't have to equal the generation. That matters because a new TPM counter doesn't start at 1. On its first increment the TPM sets it to the highest value any NV counter on that TPM has ever held, plus one, and the reference implementation keeps that maximum when an index is deleted and across TPM2_Clear. The file records whatever value the counter has, so a TPM that counted high for an earlier cluster works for a new one.

The store catches an old copy of the state directory coming back from a backup or a VM snapshot. That copy has an old counter value in its generation file, and Load refuses it. Deleting the file gets refused the same way. Root on the node is a different story. Root can write a file with any generation and the current counter value, and nothing in the TPM tells the two apart. Against root, `tpm-nv` is no stronger than the `file` store.

One case needs an operator. A node reinstalled with an empty state directory finds the index still counting, with no file. A crash inside the first Store on an index, between the increment and the rename, leaves the same state. Set `tpm.nvIndex` to an unused index, or delete the old index with owner auth (`tpm2_nvundefine 0x01805357` from tpm2-tools) so the next Store defines it again.

## When the TPM changes

If the TPM is cleared, or the state file ends up on another machine, Open fails with TPM_RC_INTEGRITY while loading the keys. The package never creates new keys over an existing state file. To recover, move `tpm-keys.json` away and restart, which creates new keys. Then an admin runs `kanebitsu node add` with the new NodeInfo and adds tpm slots for the node again. Nothing can open the node's old tpm slots anymore, so remove them with `kanebitsu slot remove`.

TPM2_Clear also removes the NV counter, and the generation store then refuses its old file. Move `tpm-nv-*.json` away together with `tpm-keys.json`.

## Tests

```
cd slots/tpm
go test ./...
```

The tests run against the go-tpm-tools TPM simulator, which builds with cgo and needs gcc and the OpenSSL headers. They never open a TPM device. `TestHardwareTPM` runs RSA and hybrid wrap and unwrap, quote and verify against a real TPM when `KANEBITSU_TEST_TPM_DEVICE` names its device. It keeps its keys in a temporary directory and leaves NV alone.
