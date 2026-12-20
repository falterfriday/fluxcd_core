#!/bin/sh
# Rebuilds apps/bob/kubeconfigs.sops.yaml (Secret bob/bob-kubeconfigs) from the
# chart-managed bob-agent token on each remote cluster (stp-labs/bob ADR-0005).
# One key per cluster, named after its kubectl context. Nothing is written
# unless every cluster succeeds, and no token is printed.
set -eu

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
BOB_REPO="${BOB_REPO:-$REPO_ROOT/../stp-labs/bob}"
CONTEXTS="${KUBECONFIG_CONTEXTS:-staging production internal}"
OUT="apps/bob/kubeconfigs.sops.yaml"
BUILD="$BOB_REPO/scripts/target-kubeconfig.sh"

for bin in kubectl sops python3; do
  command -v "$bin" >/dev/null || { echo "ERROR: $bin not on PATH" >&2; exit 1; }
done
[ -f "$BUILD" ] || { echo "ERROR: $BUILD not found; set BOB_REPO to the stp-labs/bob checkout" >&2; exit 1; }

umask 077
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

echo "==> building bob-agent kubeconfigs"
pairs=""
for c in $CONTEXTS; do
  bash "$BUILD" agent "$c" "$c" > "$TMP/kc-$c" || { echo "ERROR: could not build the bob-agent kubeconfig for context $c; $OUT is unchanged" >&2; exit 1; }
  server=$(sed -n 's/^ *server: //p' "$TMP/kc-$c")
  echo "    $c: $server"
  pairs="$pairs $c=$TMP/kc-$c"
done

# Same Secret layout as the former bob-secrets-from-vault.sh: Opaque, stringData, one key per cluster.
python3 -I - bob-kubeconfigs bob "$TMP/kubeconfigs.json" $pairs <<'PY'
import json, sys
name, ns, out, *pairs = sys.argv[1:]
data = {}
for pair in pairs:
    key, path = pair.split("=", 1)
    with open(path) as f:
        data[key] = f.read()
doc = {"apiVersion": "v1", "kind": "Secret",
       "metadata": {"name": name, "namespace": ns},
       "type": "Opaque", "stringData": data}
with open(out, "w") as f:
    json.dump(doc, f, indent=2)
PY

sops --encrypt --config "$REPO_ROOT/.sops.yaml" --filename-override "$OUT" "$TMP/kubeconfigs.json" > "$REPO_ROOT/$OUT.tmp"
mv "$REPO_ROOT/$OUT.tmp" "$REPO_ROOT/$OUT"
echo "==> wrote $OUT. No values were printed."
