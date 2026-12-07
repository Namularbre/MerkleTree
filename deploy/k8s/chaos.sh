#!/usr/bin/env sh
# Failure scenarios for the demo of the replicated log on Kubernetes.
#
#   ./chaos.sh status          role, leader, term and tree size seen by each replica
#   ./chaos.sh write [text]    append an entry through the client Service (needs MERKLE_WRITER_KEY)
#   ./chaos.sh kill-leader     delete the leader's pod: a new leader is elected, the pod comes back and catches up
#   ./chaos.sh kill <n>        delete pod merkle-log-<n>
#   ./chaos.sh partition <n>   cut merkle-log-<n> off from the others (needs a CNI that enforces NetworkPolicy)
#   ./chaos.sh heal <n>        end the partition of merkle-log-<n>
#   ./chaos.sh drain <node>    drain a Kubernetes node: the PodDisruptionBudget keeps 2 replicas up
#   ./chaos.sh tamper <n> [i]  edit entry i (default 0) in merkle-log-<n>'s entries.jsonl, then restart the pod:
#                              it rebuilds a different tree, and the auditor raises an InconsistentHistory alert
#   ./chaos.sh audit           run an audit round now and print the auditor's verdict
#   ./chaos.sh alerts          the auditor's alert history
set -eu
NS=${NS:-merkle-log}
REPLICAS=${REPLICAS:-3}

# Calls a replica's API through the Kubernetes API server (no port-forward needed).
api() { kubectl get --raw "/api/v1/namespaces/$NS/pods/merkle-log-$1:8080/proxy$2" 2>/dev/null; }

status() {
  i=0
  while [ "$i" -lt "$REPLICAS" ]; do
    printf 'merkle-log-%s  ' "$i"
    api "$i" /v1/cluster | sed -E 's/.*"role":"([^"]*)".*"leader":(null|"[^"]*").*"term":([0-9]+).*"tree_size":([0-9]+).*/role=\1 leader=\2 term=\3 tree_size=\4/' || echo "unreachable"
    echo
    i=$((i + 1))
  done
}

leader() {
  i=0
  while [ "$i" -lt "$REPLICAS" ]; do
    if api "$i" /v1/cluster | grep -q '"role":"leader"'; then echo "$i"; return; fi
    i=$((i + 1))
  done
  echo "no leader" >&2; exit 1
}

case "${1:-status}" in
  status) status ;;
  write)
    : "${MERKLE_WRITER_KEY:?set MERKLE_WRITER_KEY}"
    kubectl -n "$NS" run "merkle-write-$(date +%s)" --rm -i --restart=Never --image=curlimages/curl -- \
      -s -X POST http://merkle-log-api/v1/entries -H "X-Api-Key: $MERKLE_WRITER_KEY" -H 'Content-Type: application/json' \
      -d "{\"source\":\"chaos\",\"text\":\"${2:-chaos test $(date -u +%FT%TZ)}\"}"
    echo ;;
  kill-leader) n=$(leader); echo "Deleting the leader merkle-log-$n"; kubectl -n "$NS" delete pod "merkle-log-$n" --wait=false ;;
  kill) kubectl -n "$NS" delete pod "merkle-log-$2" --wait=false ;;
  partition) kubectl -n "$NS" label pod "merkle-log-$2" merkle-log/partition=isolated --overwrite ;;
  heal) kubectl -n "$NS" label pod "merkle-log-$2" merkle-log/partition- ;;
  drain) kubectl drain "$2" --ignore-daemonsets --delete-emptydir-data ;;
  tamper)
    line=$(( ${3:-0} + 1 ))
    echo "Editing entry ${3:-0} on merkle-log-$2's disk, then restarting it"
    kubectl -n "$NS" exec "merkle-log-$2" -- sed -i "${line}s/\"text\":\"/\"text\":\"TAMPERED /" /data/entries.jsonl
    kubectl -n "$NS" delete pod "merkle-log-$2" --wait=false ;;
  audit)
    kubectl -n "$NS" run "merkle-audit-$(date +%s)" --rm -i --restart=Never --image=curlimages/curl -- \
      -s -X POST http://merkle-auditor:7100/v1/audit
    echo ;;
  alerts) kubectl get --raw "/api/v1/namespaces/$NS/services/merkle-auditor:7100/proxy/v1/alerts"; echo ;;
  *) sed -n '2,16p' "$0"; exit 1 ;;
esac
