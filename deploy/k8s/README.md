# Deploying the Merkle log on Kubernetes

Three replicas in a StatefulSet, kept in sync with Raft (see `base/merkle-log.yaml` for the why of each setting), and
the independent auditor that checks them (`base/auditor.yaml`).

```
deploy/k8s/
  base/                 the replicas, the auditor, services, PodDisruptionBudget, NetworkPolicies, secret (secret.env)
  overlays/hyperv/      the Hyper-V VM (amd64): image from ghcr.io, API on NodePort 30080
  overlays/rpi/         the Raspberry Pi cluster (arm64): same, with longer Raft timeouts
  components/nodeport/  shared by the overlays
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

## 2. The secrets

```sh
cp deploy/k8s/base/secret.env.example deploy/k8s/base/secret.env    # git-ignored
# MerkleLog__SigningKey=$(openssl rand -base64 32)
# KEY=$(openssl rand -base64 32)   -> give KEY to the writer (shop, chaos.sh write)
# Auth__ApiKeys__shop=$(printf '%s' "$KEY" | sha256sum | cut -d' ' -f1)
```

Keep the same signing key across redeployments: the tree heads already published were signed with it.

Recommended: pin the log's public key in the auditor by adding `LOG_PUBLIC_KEY=<base64>` to `secret.env` (the value of
`public_key` in `GET /v1/log-info`). Without it, the auditor trusts the key it sees on its first round.

## 3. Deploy

```sh
kubectl apply -k deploy/k8s/overlays/hyperv      # or overlays/rpi
kubectl -n merkle-log rollout status statefulset/merkle-log
deploy/k8s/chaos.sh status                       # one leader, two followers, same term and tree size
curl http://<node-ip>:30080/v1/sth               # signed tree head, from outside the cluster
kubectl -n merkle-log port-forward svc/merkle-auditor 7100   # then http://localhost:7100/v1/status and /v1/alerts
```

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
