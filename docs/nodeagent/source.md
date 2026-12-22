# Node agent secret source

`nodeagent/source` is the part of `kanebitsu-node` that holds secret values, talks to the clouds and shares state with the other nodes. It implements `api.SecretSource`. The CSI side calls `Mount` when it writes a secret file and `Reload` when an app opens that file again. The source decides whether the answer comes from memory, from another node, or from a cloud API call.

## What each agent keeps

Each agent keeps one map in memory. The key is the provider, the region (AWS only), the account (AWS secrets given by name) and the secret ID. An entry holds the value, the cloud's version ID, `observedAt`, `confirmedAt`, a pending flag and `limitUntil`. Values never touch disk. At start the agent calls `mlockall` so the kernel cannot swap them out. Without CAP_IPC_LOCK or a big enough `RLIMIT_MEMLOCK` that call fails, and the agent logs a warning and keeps going.

AWS looks up a secret name in the account of the calling role, so `prod/db` in one account and `prod/db` in another are two secrets. For a name, the agent takes the account from the pod's role ARN and puts it in the key. A full ARN names its account and gets no account in the key. A pod without a role ARN, or with one that names no account, gets an error for a name.

An entry that no mount, reload, fetch or peer update has touched for twice `AllowTTL` drops out of snapshots, and out of the map at the next sweep. A sweep runs when the agent applies an update, at most once per `AllowTTL`, and it drops expired decisions too.

The agent also keeps allow decisions. A decision says that one cloud identity read one secret successfully at a given time. The key is the provider, namespace, service account, cloud identity and secret, plus the pod UID when `PerPodAllow` is on. The cloud identity is the role ARN for AWS, the impersonated Google service account or the federated principal for GCP, and the client ID for Azure. A decision lasts `AllowTTL`.

Cloud credentials stay in memory per pod and identity, and the agent uses each one until one minute before it expires. Storing a new credential drops every expired one. `Forget`, which the CSI side calls when a pod's last volume goes away, drops that pod's credentials and its per-pod decisions.

## Mount

1. With a live decision for this pod's key and a value in the map, `Mount` returns the map value. No cloud call.
2. Otherwise it exchanges the pod's token for cloud credentials and fetches the secret as the pod. On success it stores the value, records the decision and sends both to every other node.

One fetch per decision key runs on a node at a time. A mount or reload with the same key that arrives while it runs waits for it and gets its value or its error. A caller whose context ends stops waiting, and the fetch goes on for the others. The fetch runs detached from its callers, under `CloudTimeout`. After it finishes, the next caller finds the decision and the value in the map, or starts a new fetch if that one failed.

So the first pod of a Deployment pays for one fetch, and every pod with the same service account and identity on any node mounts from memory for the next five minutes. When a rollout starts many of those pods on one node before the value is there, that node still makes one fetch. With `PerPodAllow` every pod has its own key, so every pod fetches.

## Reload

The rules run in this order.

1. A pinned version (GCP `.../versions/N`, Azure `.../NAME/VERSION`) never changes. Return the current file contents.
2. If the map value differs from the file and the pod's identity has a live allow decision, return the map value. Another node already saw the new version. Without a live decision, the agent first fetches the secret as the pod. That fetch records a decision, and the agent returns the newest value in the map. If the fetch fails, for example because the identity lost access, the reload fails and the app keeps reading the old file.
3. On the first reload after a write (`attempt` 0 or 1), return the file contents. An app has to open the file a second time before the agent asks the cloud.
4. If any node confirmed the secret with its cloud after the app's previous read, return the file contents.
5. If `limitUntil` is in the future and no AWS rotation is pending, return the file contents.
6. Otherwise check the cloud. Only one check per secret runs on a node at a time, with the credentials of the caller that started it, and other callers wait for it. A waiter takes a new version from the check only while its own identity has a live allow decision. Otherwise it fetches the secret as its pod first, as in rule 2. If the check fails, waiters with the starter's decision key get the error, and the others go through these rules again with their own credentials.
   - A new current version gets fetched, stored with `limitUntil = now + CheckInterval`, sent to the other nodes and returned.
   - An AWS version labeled `AWSPENDING` without `AWSCURRENT` means a rotation is under way. The agent marks the entry pending, so rule 5 stops applying until the rotation ends.
   - Otherwise the agent records the confirmation, sets `limitUntil = now + CheckInterval` and tells the other nodes. If a peer or another fetch stored a newer value while the check ran, the reload applies rule 2 to that value.

Rule 2 costs each identity at most one fetch per `AllowTTL`, and revoking an identity's access stops new values within `AllowTTL` of its last successful read. Its fetch is the one `Mount` uses, so reloads and mounts by one identity that arrive together share it.

With the defaults, a secret that apps keep reloading costs about one version check per minute across the whole cluster. Two nodes can still check at the same moment when the limit runs out, and a pending AWS rotation skips the limit, so reloads keep checking until it ends.

## Providers

`SecretRef.Provider` picks the provider. Empty means `aws`. The name is case-insensitive.

| Provider | `ref.ID` | Token audience | Identity | Calls |
|---|---|---|---|---|
| `aws` | secret name or ARN, region from `ref.Region` or `DefaultRegion` | `sts.amazonaws.com` | role ARN from `eks.amazonaws.com/role-arn` or the `roleArn` volume attribute | `AssumeRoleWithWebIdentity` on the regional STS endpoint, `GetSecretValue`, `DescribeSecret` |
| `gcp` | `projects/P/secrets/S` or `projects/P/secrets/S/versions/V` | `GCPAudience` | `iam.gke.io/gcp-service-account` if set, else the pool principal for `system:serviceaccount:NS:SA` | STS token exchange at `sts.googleapis.com`, optional `generateAccessToken`, `AccessSecretVersion`, `GetSecretVersion` on `versions/latest` |
| `azure` | `https://VAULT.vault.azure.net/secrets/NAME` or `.../NAME/VERSION` | `api://AzureADTokenExchange` | `azure.workload.identity/client-id`, tenant from `azure.workload.identity/tenant-id` or `AzureTenantID` | client assertion token for the vault domain, `https://vault.azure.net/.default` in the public cloud, `GetSecret` |

Permissions each pod identity needs:

- AWS: `secretsmanager:GetSecretValue` and `secretsmanager:DescribeSecret` on the secret, and a trust policy that lets the cluster's OIDC provider assume the role for the service account.
- GCP: `secretmanager.versions.access` and `secretmanager.versions.get` on the secret. `roles/secretmanager.secretAccessor` covers only the first, so add `roles/secretmanager.viewer` or a custom role. With impersonation, the pool principal also needs `roles/iam.workloadIdentityUser` on the Google service account.
- Azure: `Key Vault Secrets User`, or `get` on secrets in an access policy. The managed identity or app registration needs a federated credential for the cluster's issuer, subject `system:serviceaccount:NS:SA` and audience `api://AzureADTokenExchange`.

The Azure check reads the latest secret with `GetSecret`, because Key Vault has no call that returns one secret's properties without its value. When the version changed, the agent uses the value from that same response, so an Azure version change costs one call where AWS and GCP cost two.

The Azure token scope follows the vault's host, so a vault in a sovereign cloud gets a token for its own domain. The credential cache keys tokens by scope too, so a pod's token for one vault domain never goes to a vault in another. The standard SDK variables for endpoints, CA bundles, FIPS, the Azure authority and the GCP universe domain apply, and [nodeagent.md](../nodeagent.md#cloud-sdk-settings) lists them.

## Peers

Peers are the endpoints of the `PeerService` Service in `Namespace`. The agent watches its EndpointSlices with client-go. It skips its own endpoint by node name and skips terminating endpoints. The port is the one named `PeerPortName`, or the slice's first port when that is empty.

Peers talk HTTPS with mutual TLS on `ListenAddr`. Each side checks the other's certificate the same way. The certificate has to chain to `TLSCAFile`, list both the serverAuth and clientAuth extended key usages, and carry a common name from `PeerNames`, which defaults to `kanebitsu-node`. The agent refuses a certificate with no extended key usages or with only anyExtendedKeyUsage, even though Go's x509 package accepts those for either use. Clients dial pod IPs, so they skip the host name check.

The link is TLS 1.3 only, with key exchange limited to `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. Every certificate in the chain must have an ML-DSA key. A peer without hybrid post-quantum support fails the handshake, and so does an ECDSA or RSA certificate. The cloud SDK clients keep Go's default TLS settings, and `AWS_CA_BUNDLE` sets the CAs for AWS calls.

A peer can read every cached value with `GET /v1/snapshot` and push values with `POST /v1/update`. The name and usage checks keep out an admin or master certificate signed by a shared CA. Still, give the node agents a CA that signs nothing else. With a shared CA, anyone who can issue certificates from it for another component can also issue one named `kanebitsu-node`.

| Endpoint | Body |
|---|---|
| `GET /v1/snapshot` | every entry used within twice `AllowTTL`, and every live decision |
| `POST /v1/update` | entries, confirmations and decisions |

Every local change goes to every other peer at once, in parallel, with a `PeerTimeout` deadline. `Mount` and `Reload` return without waiting for those sends. A send that fails gets logged and dropped. Nothing retries it.

Updates merge the same way on every node, whatever order they arrive in. The value with the newer `observedAt` wins. `confirmedAt` and `limitUntil` take the later time. `pending` comes from whichever side has the newer `confirmedAt`. A decision keeps its later time, and a decision stamped in the future is cut back to the receiver's clock. The receiver cuts back entries and confirmations the same way. An `observedAt` or `confirmedAt` in the future becomes the receiver's clock, and a `limitUntil` later than the receiver's clock plus `CheckInterval` becomes that time. A node with a fast clock, or a peer that sends year 9999, cannot pin an old value or stop version checks.

At start the agent waits for the EndpointSlice cache (at most `StartTimeout`) and copies the snapshot from the first peer that answers, trying ready endpoints first. If none answers it starts empty.

## Config

`source.Config` is filled in by the `kanebitsu-node` binary.

| Field | Default | Meaning |
|---|---|---|
| `NodeName` | | this node, used to skip its own endpoint. Set it from the downward API. |
| `Namespace` | | namespace of the peer Service. Required with `PeerService`. |
| `PeerService` | | headless Service whose endpoints are the peers. Empty runs without peers. |
| `PeerPortName` | first port | EndpointSlice port name for the peer listener |
| `ListenAddr` | | peer listener, for example `:7443`. Empty serves nothing. |
| `TLSCertFile`, `TLSKeyFile`, `TLSCAFile` | | peer certificate, key and CA. Required with `PeerService` or `ListenAddr`. |
| `PeerNames` | `kanebitsu-node` | common names a peer certificate may carry. The binary takes a comma-separated list in `-peer-names` or `KANEBITSU_PEER_NAMES`. |
| `DefaultRegion` | | AWS region for refs without one |
| `GCPAudience` | | `//iam.googleapis.com/projects/NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER` |
| `AzureTenantID` | | tenant for service accounts without the tenant annotation |
| `AllowTTL` | 5m | lifetime of an allow decision |
| `CheckInterval` | 1m | minimum time between version checks of one secret, cluster-wide |
| `PerPodAllow` | false | key decisions by pod UID too, so every pod proves access itself |
| `Kubeconfig` | in-cluster | kubeconfig for the EndpointSlice watch |
| `PeerTimeout` | 2s | deadline for one update to one peer |
| `SnapshotTimeout` | 10s | deadline for one snapshot fetch |
| `StartTimeout` | 30s | how long start waits for the cache sync and a snapshot |
| `CloudTimeout` | 10s | deadline for the cloud calls of one fetch or one version check. Both run detached from their callers. |

`Logger`, `Clock`, `AWS`, `GCP`, `Azure` and `KubeClient` replace the defaults in tests.

The context given to `New` controls the agent's lifetime. Cancelling it stops the peer listener and the EndpointSlice watch.

## Running it

The node agent DaemonSet needs:

- The peer certificate, key and CA in the Secret `kanebitsu-node-tls`. cert-manager cannot issue ML-DSA certificates yet, so make them with the CLI, from a CA that signs nothing else:

  ```
  kanebitsu pki ca --cn kanebitsu-node-ca --out node-ca
  kanebitsu pki issue --ca node-ca --cn kanebitsu-node --server --client --out node-tls
  ```

  `node-tls` then holds `tls.crt`, `tls.key` and a copy of `ca.crt`. All nodes can share the one certificate. It is valid for 365 days unless you pass `--days`. If you pick another common name, list it in `PeerNames`.
- A headless Service with a named port for the peer listener.
- RBAC to list and watch `endpointslices` in its namespace.
- `NODE_NAME` and the pod namespace from the downward API.
- CAP_IPC_LOCK, which the privileged DaemonSet already has.

The agent loads the certificate once at start. A renewed certificate takes effect when the pod restarts.

Logs carry secret IDs, versions, pods and peer addresses. They never carry values.
