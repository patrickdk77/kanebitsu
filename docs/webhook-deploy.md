# Running kanebitsu-webhook in Kubernetes

`deploy/webhook/` runs the webhook as one pod with its keys on a persistent volume. [webhook.md](webhook.md) says what the webhook does and what each config key means. This page covers the manifests.

| File | Contents |
|---|---|
| `configmap.yaml` | ConfigMap `kanebitsu-webhook-config` with `webhook.yaml`. It lists every key the webhook reads, with comments. |
| `pvc.yaml` | PersistentVolumeClaim `kanebitsu-webhook-state`, 1Gi, ReadWriteOnce, for the keys and the generation file. |
| `deployment.yaml` | Deployment `kanebitsu-webhook`, one replica, Recreate strategy. |
| `service.yaml` | ClusterIP Service `kanebitsu-webhook`, port 443 to the pod's 8443. |

Everything goes into the `kanebitsu` namespace from `deploy/nodeagent/namespace.yaml`. The two TLS Secrets have no manifest. You create them from the certificate files, so a `kubectl apply` of the directory never replaces them with placeholders.

## Which cluster

Run the webhook in a different cluster from the one whose KMS plugins it unlocks. Its TLS Secrets are Kubernetes Secrets, and that cluster's apiserver decrypts Secrets through those same plugins. While the plugins are locked, a new webhook pod cannot mount its Secrets and never starts, so the tang slot that should unlock them has no server.

## Certificates

Every kanebitsu TLS link needs ML-DSA certificates, and cert-manager cannot issue them yet. Make them with the CLI. [cli.md](cli.md) explains the flags, and its "One CA per role" section says which CA goes in which trust file. `~/master-ca` and `~/admin-ca` are the CAs that signed the KMS plugins' and the admins' certificates. The webhook gets a CA of its own:

```
kanebitsu pki ca --cn "prod webhook CA" --out ~/webhook-ca
kanebitsu pki issue --ca ~/webhook-ca --cn webhook \
  --dns unlock.example,kanebitsu-webhook.kanebitsu.svc --server --out webhook
kanebitsu pki issue --ca ~/master-ca --cn webhook-chain --client --out webhook-chain
kanebitsu pki issue --ca ~/admin-ca --cn alice --client --out alice
cp ~/admin-ca/ca.crt webhook/ca.crt
```

The listener certificate needs a `--dns` or `--ip` entry for every host that clients put in `webhook.url` in cli.yaml and in tang slot URLs. Each `pki issue` writes `tls.crt`, `tls.key` and a copy of the CA that signed it as `ca.crt` into its own directory. The Secrets use the same three names. `~/webhook-ca/ca.crt` goes to the clients, as the `ca` of the plugins' `tang.servers` entry or `tang.caFile`, and as `webhook.ca` in each admin's cli.yaml.

| Secret | Keys | Config |
|---|---|---|
| `kanebitsu-webhook-tls` | `tls.crt` and `tls.key` from `webhook/`. `ca.crt` is the CA that signs admin client certificates. | `tls` |
| `kanebitsu-webhook-chain-tls` | `tls.crt`, `tls.key` and `ca.crt` from `webhook-chain/`. `ca.crt` must be the CA that signed the masters' `peerListen` certificates. | `chain.tls` |

The copy in `webhook-chain/` is the master CA, which is what `chain.tls` needs. The copy in `webhook/` would be the webhook CA, so the last command above replaces it with the admin CA. Under `clientAuth: all`, append the master CA to `webhook/ca.crt` as well, so the plugins' client certificates pass. Every master lists the chain certificate's CN, `webhook-chain` here, in `peerNames` in kms.yaml.

## Config

Edit `deploy/webhook/configmap.yaml` before you apply it. Four keys have no default that works:

- `cluster` is the `cluster` from every master's kms.yaml.
- `chain.masters` holds the `peerListen` URL of every KMS plugin.
- `bootstrapSigners` is the signer set from every master's kms.yaml. `kanebitsu signer pubkey` prints one entry.
- `tls.adminNames` lists the CN of each admin's client certificate, `alice` above.

The other keys keep the webhook's defaults: manual approval, required attestation, a 10 minute hold, no notify command and no expected PCRs. `clientAuth: admin` asks for a client certificate on `/v1/pending` and `/v1/approve` and nowhere else.

The webhook reads the file only at start. After a change, run `kubectl -n kanebitsu rollout restart deployment/kanebitsu-webhook`.

## Install

```
export KANEBITSU_IMAGE_REPO=registry.example/kanebitsu
export KANEBITSU_IMAGE_TAG=latest
kubectl apply -f deploy/nodeagent/namespace.yaml
kubectl -n kanebitsu create secret generic kanebitsu-webhook-tls \
  --from-file=webhook/tls.crt --from-file=webhook/tls.key --from-file=webhook/ca.crt
kubectl -n kanebitsu create secret generic kanebitsu-webhook-chain-tls \
  --from-file=webhook-chain/tls.crt --from-file=webhook-chain/tls.key --from-file=webhook-chain/ca.crt
kubectl apply -f deploy/webhook/configmap.yaml -f deploy/webhook/pvc.yaml -f deploy/webhook/service.yaml
envsubst '$KANEBITSU_IMAGE_REPO $KANEBITSU_IMAGE_TAG' < deploy/webhook/deployment.yaml | kubectl apply -f -
```

`KANEBITSU_IMAGE_REPO` is the registry path you pushed the image to, as in [packaging.md](packaging.md). `make images` tags `latest`, so `KANEBITSU_IMAGE_TAG` stays `latest` unless you tagged and pushed another. Export both first. envsubst turns an unset variable into an empty string, and an image name that ends in `:` is not valid.

Then read the log:

```
kubectl -n kanebitsu logs deploy/kanebitsu-webhook
```

On its first start the webhook logs a `generated key` line for each key file it creates, then a `listening` line with the advertised signing thumbprints. A `no verified record yet` warning means it could not fetch or verify a chain from the masters. Attested requests and approvals get 503 until one verifies.

`kanebitsu webhook thumbprint https://unlock.example/` prints the two pins for a tang leaf. [webhook.md](webhook.md) shows how to write the leaf.

## Reaching it

The Service is ClusterIP. KMS plugins and admin CLIs usually sit outside the cluster, so change the type to LoadBalancer or NodePort, or put a TCP passthrough proxy in front. Clients have to reach the webhook's own TLS listener. A proxy that ends TLS would see the ML-KEM shared secret that the webhook returns in a response header.

A held request sends nothing for up to `hold`, 10 minutes by default. Every load balancer and proxy on the path needs an idle timeout longer than that, and so does the plugins' `tang.wait`.

## One replica

The webhook keeps pending entries and challenge nonces in memory. With two replicas, a nonce from one pod gets 403 at the other, and an approval that reaches the pod without the entry gets 404. Keep `replicas: 1`.

With the Recreate strategy Kubernetes stops the old pod before it starts the new one, so two pods never share the key volume. A rollout or restart cuts off every held request and forgets every pending entry. Do it while no unlock is waiting.

## The key volume

The Deployment mounts the claim at `/var/lib/kanebitsu-webhook`. It holds `keys/` and the generation file. The webhook creates the Tang signing key, the Tang exchange key and the ML-KEM key in `keys/` on its first start. `fsGroup: 65532` lets the nonroot user write there.

Losing the volume breaks every tang slot bound to those keys. A new volume gets new keys, and no slot wrapped to the old ones unlocks again.

- Set the bound PersistentVolume's `reclaimPolicy` to `Retain`. A dynamically provisioned volume takes its StorageClass's policy, which defaults to `Delete`, and then deleting the claim deletes the keys.
- Back up `keys/`. Anyone holding that copy and a copy of the keyring can open a tang slot without approval, so guard the backup. A key whose policy needs an admin age slot next to the tang slot stays closed even then.
- Restore `keys/` onto a new volume before the webhook first starts on it. On an empty volume it creates new keys.

## Probes

Both probes are `tcpSocket` checks on port 8443. They pass whatever `clientAuth` is set to and whatever Go version the kubelet was built with. A TCP probe closes the connection before any handshake, so the webhook logs an `http: TLS handshake error` line for each one.

An `httpGet` probe on `/adv` over HTTPS would test more, but it passes only when the kubelet's Go TLS client offers the ML-DSA signature schemes (Go 1.27 and later) and `clientAuth` is not `all`. Otherwise the pod never turns ready and the liveness probe restarts it over and over, so `tcpSocket` is the default.

## Pod settings

The pod runs as UID and GID 65532 with `runAsNonRoot`, a read-only root filesystem, no privilege escalation, all capabilities dropped and the RuntimeDefault seccomp profile. That passes the Pod Security `restricted` level. It mounts no ServiceAccount token, because the webhook never calls the Kubernetes API.

It requests 10m CPU and 64Mi of memory, with a 512Mi memory limit. Each chain fetch reads up to 64 MiB from every master, so raise the limit if the chain grows large.

The image has no shell, and the root filesystem is read-only. A `notify` command has to be a binary in the image or on a mounted volume. The only writable path in the pod is the key volume, so mount an emptyDir for a command that needs scratch space.
