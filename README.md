# kanebitsu

kanebitsu is two separate tools for secrets on Kubernetes. They live in one Go workspace but never talk to each other, so you can run either one alone.

- The node agent puts secrets from AWS Secrets Manager, Google Secret Manager and Azure Key Vault into pods as files. The values never become Kubernetes Secrets.
- The KMS plugin encrypts Kubernetes Secrets in etcd on self-managed control planes. Its root key opens only through a policy you write out of node TPMs, cloud KMS keys, an approval webhook, admin age keys and passwords. Admins sign every change to that policy.

## Cloud secrets as files

A pod asks for secrets with an inline CSI volume. The agent on its node fetches each secret as the pod, with the pod's own service account token and the cloud's workload identity. It writes the values to a tmpfs and binds that tmpfs into the pod. Nothing goes through a Kubernetes Secret, so RBAC on Secrets, etcd and etcd backups never see these values.

The agent refreshes a file only when the app opens it again. Every file carries a fanotify permission mark, so each open waits until the agent has decided what the file should hold. An app reads its credential at start. When the credential stops working, the app reads the file again, and that reopen is the signal. The first reopen gets a newer value only if another node already has one. A second reopen checks the cloud, and all the agents together check one secret about once a minute at most. An app that never reopens its file costs no API calls after it starts.

The agents share values and allow decisions with each other over mutual TLS. Once one pod has read a secret, other pods with the same namespace, service account and cloud identity mount it from memory on any node for the next five minutes. A Deployment rollout pays for one fetch, not one per pod.

Syncing cloud secrets into Kubernetes Secrets puts them in etcd and hands them to everyone who can read Secrets in that namespace. Polling mounted secrets on a timer costs calls in proportion to pods times polls, whether anything changed or not, and the app still runs on a stale value until the next poll. The node agent avoids both.

## etcd encryption with a policy-bound root key

`kanebitsu-kms` runs as a systemd service on every control-plane node and speaks KMS v2 to kube-apiserver over a unix socket. It seals the apiserver's DEK seeds with a 32-byte root key K. K lives in the plugin's locked memory. On disk there are only shares of it, each wrapped by one unlock method, which kanebitsu calls a slot.

The policy says which combinations of slots rebuild K:

```
1 of [2 of [1 of [tpm:m1, tpm:m2, tpm:m3], tang:https://unlock.example/?thp=AbC&kem=XyZ&attest=tpm],
      awskms:arn:aws:kms:us-east-1:111122223333:key/abcd,
      2 of [age:age1pq1aaa, age:age1pq1bbb, age:age1pq1ccc]]
```

With this policy a master opens K with its own TPM plus an unlock that a person approved through the webhook. The AWS KMS key opens it alone too, and so do two of the three admins' age keys. At start each master unlocks its own copy of K through the slots it can use by itself, in the order you configure. A tang slot waits there for the approval. Age and password slots wait for an admin to run `kanebitsu unlock`.

The policy, the keys and the list of approved nodes live in a keyring record. A threshold of admins from the previous record's signer set signs every record, and each record carries the hash of the one before it. No master can change the policy alone. The masters pass the chain of records to each other and refuse any chain older than the newest one they have seen.

The built-in aescbc, aesgcm and secretbox providers keep their key in the EncryptionConfiguration file on each master, so a copy of that disk or its backup opens etcd. A cloud KMS plugin makes one cloud account and its credentials the only key. kanebitsu can demand two things at once, such as the node's own TPM and a person, and it can keep a recovery path that needs no cloud and no hardware.

## Post-quantum

Every link between kanebitsu components runs TLS 1.3 with a hybrid ML-KEM key exchange and ML-DSA certificates. TPM and webhook slots combine a classical half with ML-KEM-768, record signers can use ML-DSA keys, and the cloud KMS slots are symmetric. Some pieces stay classical because the hardware or the other end has nothing better. [docs/security.md](docs/security.md) lists them and says why.

## Architecture

```
Secret delivery, on every node

  app in a pod
        |
        | open() of a secret file, held by fanotify
        v
  kanebitsu-node  <--- values and allow decisions, mTLS --->  kanebitsu-node on other nodes
  tmpfs, values in locked memory
        |
        | calls made as the pod, with its service account token
        v
  AWS Secrets Manager, Google Secret Manager, Azure Key Vault


etcd encryption, on every control-plane node

  kube-apiserver
        |
        | KMS v2 over a unix socket
        v
  kanebitsu-kms  <--- chain push and pull, mTLS --->  kanebitsu-kms on other masters
  K in locked memory
        |
        +--> node TPM
        +--> AWS KMS, Cloud KMS, Azure Key Vault
        +--> kanebitsu-webhook, which checks a TPM quote and holds the request
                    ^
                    | signed approvals
  admin machine     |
  kanebitsu CLI ---+
        |
        +--> masters: signed records, unlock input, status
```

[docs/architecture.md](docs/architecture.md) covers the record format, the policy tree, rotation, the reload rules and peer sharing.

## Binaries

| Binary | What it is | Where it runs | Doc |
|---|---|---|---|
| `kanebitsu-node` | CSI node plugin for secret delivery | DaemonSet on every node | [docs/nodeagent.md](docs/nodeagent.md), [docs/nodeagent/source.md](docs/nodeagent/source.md) |
| `kanebitsu-kms` | KMS v2 plugin for etcd encryption | systemd service on every control-plane node | [docs/kmsplugin.md](docs/kmsplugin.md) |
| `kanebitsu-webhook` | Tang server with TPM attestation and signed approvals, for etcd encryption | its own host | [docs/webhook.md](docs/webhook.md) |
| `kanebitsu` | admin CLI for etcd encryption, and the ML-DSA certificates for both tools | admin machines | [docs/cli.md](docs/cli.md) |

The libraries behind them have their own pages. [docs/keyring.md](docs/keyring.md) covers records, policies and sharing. [docs/slots/tpm.md](docs/slots/tpm.md) covers the TPM slot, attestation and the NV generation store, and [docs/slots/soft.md](docs/slots/soft.md) the cloud, age and password slots and the signers. [docs/e2e.md](docs/e2e.md) describes the end-to-end test, and [docs/security.md](docs/security.md) is the threat model.

## Status

kanebitsu has not shipped. Two code reviews read every file, and every finding they raised is fixed. It has not run against a real TPM or a real cloud account.

GitHub Actions runs vet, the tests, the race detector, golangci-lint and govulncheck on every module for every push and pull request. It also builds the release binaries for amd64 and arm64 and runs the end-to-end tests below against real etcd and kube-apiserver. A `v` tag publishes the binaries and the amd64 and arm64 images, see [docs/packaging.md](docs/packaging.md).

| Module | Tests | How they run | Not covered yet |
|---|---|---|---|
| keyring | 53 pass | unit tests, race detector | ed25519-sk keys through ssh-agent |
| slots/tpm | 28 pass, 2 skip | the go-tpm-tools reference TPM simulator, and a swtpm vTPM through the kernel TPM driver in a KVM guest | a hardware TPM, TPMs without SHA-512, NV write throttling |
| slots/soft | 35 pass, 1 skip | local fakes of the AWS, GCP and Azure wire protocols, and a test age plugin | real cloud calls, a hardware age plugin, the Managed HSM AES path against the real service |
| webhook | 77 pass | unit tests, an independent Go Tang server and clevis client, TPM simulator quotes, real ML-DSA approval signatures | stock tangd and the clevis scripts |
| kmsplugin | 62 pass | fake backends, the real keyring, the end-to-end tests, kind | hardware TPM and cloud KMS backends |
| cli | 63 pass | fake plugin and webhook, the end-to-end tests, kind | terminal prompts |
| pqtls | 5 pass | unit tests, race detector | |
| nodeagent | 63 pass, 6 skip | fakes. The 6 tests that need root run in a KVM guest | |
| nodeagent/source | 70 pass | fakes at the HTTP layer for every cloud call | real cloud calls |
| e2e | 2 pass on the host, 2 in a KVM guest | real etcd v3.7.5 and kube-apiserver v1.38.0, binaries built from the workspace | |

Beyond the unit tests:

- TestKeyringLifecycle takes one master with password and age slots through init, rotation, rewrite and archive. TestTwoMastersWebhookRelay runs two masters that forward chains to each other, and the real webhook with TPM simulator quotes. Its admins hold a 2 of 3 ML-DSA signer set and relay age and password inputs through the webhook.
- [test/vm](test/vm/README.md) boots the host kernel in a throwaway KVM guest and runs the tests that need root: 89 in the privileged set, with fanotify, tmpfs, read-only binds and a swtpm vTPM, and the two node agent end-to-end tests with RBAC.
- On kind clusters with Kubernetes 1.37, the node agent DaemonSet ran against a fake AWS: rotation, peer sharing, refusal of a pod without access, restarts, and about 165 MiB of memory against its 512 MiB limit. The KMS plugin ran under systemd on a control-plane node with the webhook: `kubeadm init` with every Secret encrypted from its first write, unlock through webhook approval and through a password, rotation, re-encryption and rollback refusal.

Still to run: a hardware TPM on real masters, real cloud accounts for secrets, KMS keys and workload identity, stock tangd and clevis against the webhook, and a production cluster under load. [docs/security.md](docs/security.md) lists what kanebitsu does not protect against.

## Build and test

You need Go 1.27, for `crypto/mlkem`, `crypto/mldsa` and ML-DSA certificates in `crypto/x509` and `crypto/tls`. The tests in `slots/tpm` and `webhook` build the TPM simulator with cgo, so they need gcc and the OpenSSL headers.

```
make build    # bin/kanebitsu-kms, bin/kanebitsu, bin/kanebitsu-webhook, bin/kanebitsu-node
make vet
make test
```

`scripts/env.sh` caps each process at 8 GiB of address space and sets `GOFLAGS=-p=4`. The targets skip it unless you set `GO_ENV`, for example `make test GO_ENV='source scripts/env.sh &&'`. `make build` runs `CGO_ENABLED=0 go build -trimpath -buildmode=pie -ldflags "-s -w -X main.version=$(VERSION)"`. `VERSION` defaults to the `git describe --tags --always --dirty` output, and every binary prints it with `-version`, or `--version` for the CLI.

`make lint`, `make vulncheck` and `make gosec` run golangci-lint, govulncheck and gosec over every module, and `make update` runs `go get -u -t` and `go mod tidy` in every module. `make release`, `make images` and `make buildx` build the downloads and the images. [docs/packaging.md](docs/packaging.md) covers these targets, the CI jobs and how to cut a release.

`make test` and `make vet` run every module, `pqtls` and `e2e` included. The end-to-end tests need etcd and kube-apiserver binaries in `KANEBITSU_E2E_BIN` and skip without them, so a plain `make test` skips them. Run them on their own, with a longer timeout. The two node agent tests also need root, so run those in [test/vm](test/vm/README.md):

```
cd e2e && KANEBITSU_E2E_BIN=/path/to/bin go test -count=1 -v -timeout 20m ./...
```

[docs/e2e.md](docs/e2e.md) gives the versions, the download commands and their checksums.
