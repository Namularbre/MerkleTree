# Deploying the Merkle log on Kubernetes

Three replicas in a StatefulSet, kept in sync with Raft (see `base/merkle-log.yaml` for the why of each setting), and
the independent auditor that checks them (`base/auditor.yaml`).

```
deploy/k8s/
  base/                 the replicas, the auditor, services, PodDisruptionBudget, NetworkPolicies, (Secret created by hand)
  overlays/hyperv/      the Hyper-V VM (amd64): image from ghcr.io, API on NodePort 30080
  overlays/rpi/         the Raspberry Pi cluster (arm64): image from ghcr.io, Traefik ingress, longer Raft timeouts
  components/nodeport/  API on NodePort 30080 (hyperv)
  components/ingress/   API on http://merkle.cluster.home.lan, auditor on http://merkle-auditor.cluster.home.lan (rpi)
  chaos.sh              failure scenarios (status, kill-leader, partition, drain)
```

## 1. The images

`.github/workflows/image.yml` runs the tests, then builds `ghcr.io/namularbre/merkletree-api` for **amd64 and arm64**
and `ghcr.io/namularbre/merkle-auditor` on every push to `master` (tags `latest` and `sha-<commit>`). Each node pulls
the variant of its own architecture, so the VM and the Pis use the same tags.

- The first time, make both packages public (GitHub > Packages > merkletree-api / merkle-auditor > Package settings >
  Change visibility),
  or give the cluster a pull secret:
  `kubectl -n merkle-log create secret docker-registry ghcr --docker-server=ghcr.io --docker-username=<user> --docker-password=<PAT read:packages>`
  and add `imagePullSecrets: [{ name: ghcr }]` to the pod spec.
- For the experiments, pin a fixed tag in the overlay (`newTag: sha-abc1234`): the pods use `IfNotPresent`, so a node
  that already has `latest` keeps its old copy, and a restarted pod must not depend on the registry being reachable.

To build by hand instead: `docker buildx build --platform linux/amd64,linux/arm64 -f MerkleTree.Api/Dockerfile -t ghcr.io/namularbre/merkletree-api:dev --push .`

## 2. The keys (nothing to do)

No key is in git and nothing is run by hand: `base/keys-job.yaml` is a Job that Argo CD runs on the first sync
(Sync hook, wave -1, before the replicas). It creates, only if they do not exist yet:

| Secret | Namespace | Content | Read by |
|---|---|---|---|
| `merkle-log-keys` | `merkle-log` | `MerkleLog__SigningKey` (Ed25519 seed), `Auth__ApiKeys__shop` (SHA-256 of the writer key) | the replicas |
| `merkle-log-writer` | `myshop` | `api-key` (the writer key itself) | the shop (`web.yaml`, `MerkleLog__ApiKey`) |

The shop's namespace is created if the shop is not deployed yet. Later syncs see `merkle-log-keys` and change nothing,
so the log keeps its signing key. The keys never leave the cluster.

- **If the shop was synced before the log:** its pods started without the key (the log answers 401, the logs wait in
  their buffer). In Argo CD, open the shop's application, click the `web` StatefulSet, then **Restart**.
- **New keys** (new log identity): delete the Secret `merkle-log-keys` in Argo CD (resource > Delete), then **Sync**
  the log, then **Restart** `merkle-log`, `merkle-auditor` and the shop's `web`. The auditor will raise a key-change
  alert: expected, since every tree head signed with the old key can no longer be checked against the new one.
- The auditor pins the log's public key on its first round (it is not set in a Secret, because deriving it needs a
  tool the Job image lacks). It runs seconds after the keys are created, inside the cluster, so the window is small.
- Security trade-off: the Job's ClusterRole can create Secrets in any namespace, and read or update only the two
  Secrets above by name. It is needed because one Secret is in the shop's namespace.

## 3. Deploy

With Argo CD (UI > New App), one application per cluster:

| Field | Value |
|---|---|
| Repository URL | `https://github.com/Namularbre/MerkleTree.git`, revision `master` |
| Path | `deploy/k8s/overlays/rpi` (or `deploy/k8s/overlays/hyperv`) |
| Cluster / Namespace | the cluster, `merkle-log` |
| Sync policy | Manual or Automatic; no sync option needed (the namespace is in the manifests) |

Then **Sync**. Argo CD applies the namespace, runs the key Job, then starts the replicas and the auditor. Healthy
means: 3 `merkle-log` pods and 1 `merkle-auditor` pod Ready. To check from outside:
`http://merkle.cluster.home.lan/v1/cluster` (one leader, two followers), `http://merkle.cluster.home.lan/v1/sth` and
`http://merkle-auditor.cluster.home.lan/v1/status` on the Pis; `http://<vm-ip>:30080/...` on the VM.

Without Argo CD: `kubectl apply -k deploy/k8s/overlays/rpi` does the same.

What the cluster needs:

| | Hyper-V VM | Raspberry Pi cluster |
|---|---|---|
| Architecture | amd64 | arm64: a 64-bit OS on every Pi (`uname -m` prints `aarch64`), the image is not built for 32-bit ARM |
| Storage | a default StorageClass (k3s: `local-path`; minikube: `standard`) | same (`local-path` on k3s) |
| NetworkPolicy | needed for `chaos.sh partition` only: k3s enforces it, minikube needs `--cni=calico` | k3s enforces it |
| Spread | 1 node: the 3 replicas share it, so `drain` is blocked by the PodDisruptionBudget (expected) | 3 nodes or more: one replica per Pi (topologySpreadConstraints) |

A node failure test (unplug a Pi) only makes sense on the Pi cluster: on a single VM, every replica goes down with it.
Note that a StatefulSet pod on a lost node stays `Terminating` until the node comes back or you delete it with
`--force`: Kubernetes cannot tell a dead node from a partitioned one, and refuses to run two `merkle-log-1` at once.
The two remaining replicas keep the majority and keep taking writes meanwhile.

## 4. Failure scenarios

```sh
deploy/k8s/chaos.sh kill-leader     # new leader in about 1 s (2 s on the Pis); the old one comes back as a follower
deploy/k8s/chaos.sh partition 2     # merkle-log-2 is cut off: the other two keep writing, it serves stale reads
deploy/k8s/chaos.sh heal 2          # it catches up from the leader
MERKLE_WRITER_KEY=$KEY deploy/k8s/chaos.sh write "hello"
```

## Status

The image and the 3-replica Raft cluster were checked with plain containers (election, write through a follower).
The manifests render with `kubectl kustomize` for the three targets but have not yet run on a real cluster.
