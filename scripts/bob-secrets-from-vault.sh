#!/bin/sh
set -eu

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC=secret/claude-bridge
CLUSTERS="staging production internal"

ANTHROPIC_FILE="apps/bob/anthropic-token.sops.yaml"
SLACK_FILE="apps/bob/slack.sops.yaml"
KUBECONFIGS_FILE="apps/bob/kubeconfigs.sops.yaml"
WEBHOOK_BOB_FILE="apps/bob/webhook-token.sops.yaml"
WEBHOOK_AM_FILE="infrastructure/monitoring/bob-webhook-token.sops.yaml"

for bin in vault sops openssl python3; do
  command -v "$bin" >/dev/null || { echo "ERROR: $bin not on PATH" >&2; exit 1; }
done
[ -n "${VAULT_ADDR:-}" ] || { echo "ERROR: VAULT_ADDR is not set" >&2; exit 1; }
vault token lookup >/dev/null 2>&1 || { echo "ERROR: not logged in to vault at $VAULT_ADDR" >&2; exit 1; }

umask 077
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

field() {
  vault kv get -field="$2" "$1" > "$TMP/value" 2>/dev/null || { echo "ERROR: cannot read $1 field $2" >&2; exit 1; }
  [ -s "$TMP/value" ] || { echo "ERROR: $1 field $2 is empty" >&2; exit 1; }
}

encrypt() {
  sops --encrypt --config "$REPO_ROOT/.sops.yaml" --filename-override "$2" "$1" > "$REPO_ROOT/$2.tmp"
  mv "$REPO_ROOT/$2.tmp" "$REPO_ROOT/$2"
  rm -f "$1"
  echo "    wrote $2"
}

secret_yaml() {
  name=$1 ns=$2 out=$3
  shift 3
  python3 -I - "$name" "$ns" "$out" "$@" <<'PY'
import json, sys
name, ns, out, *pairs = sys.argv[1:]
data = {}
for pair in pairs:
    key, path = pair.split("=", 1)
    with open(path) as f:
        data[key] = f.read().rstrip("\n")
doc = {"apiVersion": "v1", "kind": "Secret",
       "metadata": {"name": name, "namespace": ns},
       "type": "Opaque", "stringData": data}
with open(out, "w") as f:
    json.dump(doc, f, indent=2)
PY
}

echo "==> anthropic token ($SRC/anthropic-token)"
field "$SRC/anthropic-token" token
cp "$TMP/value" "$TMP/anthropic"
python3 -I - "$TMP/anthropic" <<'PY'
import sys
t = open(sys.argv[1]).read().strip()
ok = t.startswith("sk-ant-")
print(f"    length {len(t)}, prefix {'ok' if ok else 'NOT sk-ant- (check for a seeding typo)'}")
PY
secret_yaml bob-anthropic bob "$TMP/anthropic.json" token="$TMP/anthropic"
encrypt "$TMP/anthropic.json" "$ANTHROPIC_FILE"

echo "==> slack webhook ($SRC/slack)"
field "$SRC/slack" webhook_url
cp "$TMP/value" "$TMP/slack"
secret_yaml bob-slack bob "$TMP/slack.json" webhook_url="$TMP/slack"
encrypt "$TMP/slack.json" "$SLACK_FILE"

echo "==> remote kubeconfigs ($SRC/kubeconfig-*)"
pairs=""
for c in $CLUSTERS; do
  field "$SRC/kubeconfig-$c" kubeconfig
  cp "$TMP/value" "$TMP/kc-$c"
  python3 -I - "$c" "$TMP/kc-$c" <<'PY'
import base64, datetime, json, re, sys
cluster, path = sys.argv[1:]
text = open(path).read()
m = re.search(r"^\s*token:\s*(\S+)\s*$", text, re.M)
if not m:
    print(f"    {cluster}: no bearer token found; expiry unknown")
    sys.exit(0)
try:
    body = m.group(1).split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    exp = datetime.datetime.fromtimestamp(claims["exp"], datetime.timezone.utc)
    days = (exp - datetime.datetime.now(datetime.timezone.utc)).days
    print(f"    {cluster}: token expires {exp:%Y-%m-%d} ({days} days)")
except Exception:
    print(f"    {cluster}: token is not a JWT; expiry unknown")
PY
  pairs="$pairs $c=$TMP/kc-$c"
done
secret_yaml bob-kubeconfigs bob "$TMP/kubeconfigs.json" $pairs
encrypt "$TMP/kubeconfigs.json" "$KUBECONFIGS_FILE"

echo "==> new webhook bearer token for Alertmanager -> bob"
openssl rand -base64 48 | tr -d '\n=+/' | cut -c1-48 > "$TMP/webhook"
secret_yaml bob-webhook bob "$TMP/webhook-bob.json" token="$TMP/webhook"
encrypt "$TMP/webhook-bob.json" "$WEBHOOK_BOB_FILE"
secret_yaml alertmanager-bob monitoring "$TMP/webhook-am.json" token="$TMP/webhook"
encrypt "$TMP/webhook-am.json" "$WEBHOOK_AM_FILE"

echo "==> done. No values were printed. $SRC/* in Vault is untouched and remains claude-bridge's rollback."
