#!/usr/bin/env bash
# Usage: patch-check.sh <image> [binary] [json|toml|structural] [original-image]
# toml: mint a licence, require acceptance at runtime, and require the original
#   image (if given) to reject that same licence. 0.9.x - 0.11.x, where the
#   licence sits in a plain config.toml.
# json: structural check, then install a licence over the management API and
#   require the server to report it valid, with the original image required to
#   reject the same key. 0.16.x and up, which read config.json.
# structural: key replacement only. For releases whose licence is not set
#   through the config shipped here: 0.9.x - 0.10.x (a TOML schema this script
#   does not ship) and 0.12.x - 0.15.x (registry, and no config.json to boot
#   with), so there is nothing meaningful to assert at runtime.
set -uo pipefail

IMAGE="${1:-}"
BINARY="${2:-/usr/local/bin/stalwart}"
MODE="${3:-json}"
ORIGINAL="${4:-}"
[ -n "$IMAGE" ] || { echo "usage: $0 <image> [binary] [json|toml|structural] [original-image]"; exit 2; }
case "$MODE" in json|toml|structural) ;; *) echo "mode must be json, toml or structural"; exit 2 ;; esac

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
fail() { echo "ERROR: $*"; exit 1; }

TMP=$(mktemp -d)
CIDS=""
cleanup() {
    for c in $CIDS; do docker rm -f "$c" >/dev/null 2>&1 || true; done
    rm -rf "$TMP" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "checking $IMAGE ($BINARY, mode=$MODE)"

CID=$(docker create "$IMAGE" /bin/true) || fail "cannot create a container from $IMAGE"
CIDS="$CIDS $CID"
docker cp "$CID:$BINARY" "$TMP/binary" >/dev/null 2>&1 || fail "no $BINARY in $IMAGE"
BIN="$TMP/binary"
echo "  extracted $BINARY ($(stat -c %s "$BIN") bytes)"

# patch.sh exits 6 when the binary already carries our public key.
out=$("$REPO/patch.sh" --dry-run "$BIN" 2>&1); rc=$?
case "$rc" in
    6) echo "  vendor public key replaced, patch.sh recognises the replacement" ;;
    0) printf '%s\n' "$out" | sed 's/^/    /'; fail "the vendor key is still present (unpatched binary)" ;;
    *) printf '%s\n' "$out" | sed 's/^/    /'; fail "patch.sh exited $rc" ;;
esac

if [ "$MODE" = "structural" ]; then
    echo "  vendor key replaced; this release's licence is not set through the"
    echo "  config this script ships, so there is no runtime check to make"
    echo "PATCH_OK: $IMAGE ($BINARY, mode=$MODE)"
    exit 0
fi

if [ "$MODE" = "json" ]; then
    for dep in docker curl python3; do
        command -v "$dep" >/dev/null 2>&1 || { echo "Error: '$dep' is not installed."; exit 2; }
    done
    KEY=$("$REPO/generate-license.sh" --domain example.com --quiet) || fail "cannot generate a licence"
    [ -n "$KEY" ] || fail "empty licence"
    CLI_IMAGE="${STALWART_CLI_IMAGE:-ghcr.io/stalwartlabs/cli:2.0.0}"

    # Boot in recovery mode with a pinned administrator, install the licence over
    # the management API, then restart and read the verdict from the server's own
    # log. Recovery mode is what opens a plain HTTP listener on a clean store,
    # and since 1.x the CLI is a separate image rather than part of the server.
    registry_check() {   # $1 image, $2 accept|reject, $3 label
        local img="$1" expect="$2" label="$3"
        local dir="$TMP/reg-$label" pw="PatchCheck-$$-$RANDOM" port url cid out
        mkdir -p "$dir/data"
        chmod 755 "$TMP" "$dir"
        chmod 777 "$dir/data"
        printf '{"@type":"RocksDb","path":"/var/lib/stalwart/data"}' > "$dir/config.json"
        chmod 644 "$dir/config.json"

        cid=$(docker run -d --entrypoint "$BINARY" \
            -e STALWART_RECOVERY_MODE=1 \
            -e STALWART_RECOVERY_ADMIN="admin:$pw" \
            -e STALWART_HOSTNAME=mail.example.com \
            -p 127.0.0.1::8080 \
            -v "$dir/config.json":/etc/stalwart/config.json:ro,Z \
            -v "$dir":/var/lib/stalwart:Z \
            "$img" --config /etc/stalwart/config.json) || { echo "ERROR: cannot start $img"; return 1; }
        CIDS="$CIDS $cid"

        url=""
        for _ in $(seq 1 30); do
            port=$(docker port "$cid" 8080/tcp 2>/dev/null | head -1 | sed 's/.*://')
            if [ -n "$port" ] && curl -fsS -o /dev/null "http://127.0.0.1:$port/admin" 2>/dev/null; then
                url="http://127.0.0.1:$port"
                break
            fi
            sleep 1
        done
        if [ -z "$url" ]; then
            docker logs "$cid" 2>&1 | tail -20
            echo "ERROR: $img did not open its management listener"
            return 1
        fi

        # A domain is required because SystemSettings cannot carry a
        # defaultDomainId without one, and defaultHostname decides which
        # registered domain the licence is checked against.
        python3 - "$KEY" > "$dir/plan.ndjson" <<'PY'
import json, sys
for op in (
    {"@type": "upsert", "object": "Domain", "matchOn": ["name"], "value": {"#dom": {
        "name": "example.com", "certificateManagement": {"@type": "Manual"},
        "dkimManagement": {"@type": "Manual"}, "dnsManagement": {"@type": "Manual"},
        "subAddressing": {"@type": "Enabled"}}}},
    {"@type": "update", "object": "SystemSettings", "value": {
        "defaultHostname": "mail.example.com", "defaultDomainId": "#dom"}},
    {"@type": "update", "object": "Enterprise", "value": {
        "licenseKey": {"@type": "Value", "secret": sys.argv[1]}}},
):
    print(json.dumps(op))
PY

        if ! out=$(docker run --rm -i --user 0:0 --network host -e HOME=/root \
                -e STALWART_URL="$url" -e STALWART_USER=admin -e STALWART_PASSWORD="$pw" \
                "$CLI_IMAGE" apply --stdin < "$dir/plan.ndjson" 2>&1); then
            printf '%s\n' "$out" | sed 's/^/    /'
            echo "ERROR: could not install the licence into $img"
            return 1
        fi
        if ! out=$(docker run --rm --user 0:0 --network host -e HOME=/root \
                -e STALWART_URL="$url" -e STALWART_USER=admin -e STALWART_PASSWORD="$pw" \
                "$CLI_IMAGE" create Action/ReloadSettings --json '{}' 2>&1); then
            printf '%s\n' "$out" | sed 's/^/    /'
            echo "ERROR: ReloadSettings failed on $img"
            return 1
        fi

        # The verdict is logged at startup, so restart and read the server's own
        # words rather than trusting apply's exit status.
        docker restart "$cid" >/dev/null
        sleep 10
        # The console tracer colourises its output, so strip ANSI before
        # matching: the escapes sit between a field name and its value.
        out=$(docker logs "$cid" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')

        if [ "$expect" = "accept" ]; then
            if grep -qi 'Failed to validate license key' <<< "$out"; then
                printf '%s\n' "$out" | grep -i 'licen' | tail -5
                echo "ERROR: the patched server rejected our licence"
                return 1
            fi
            if ! grep -qi 'license key is valid' <<< "$out"; then
                printf '%s\n' "$out" | grep -i 'licen' | tail -5
                echo "ERROR: the server never reported the licence as valid"
                return 1
            fi
            if ! grep -qF 'domain = "example.com"' <<< "$out"; then
                printf '%s\n' "$out" | grep -i 'licen' | tail -5
                echo "ERROR: the licence was accepted for the wrong domain"
                return 1
            fi
            echo "  licence accepted at runtime: $(printf '%s\n' "$out" | grep -i 'license key is valid' | head -1 | sed 's/.*details = "//; s/",.*//')"
        else
            if ! grep -qi 'Failed to validate license key' <<< "$out"; then
                printf '%s\n' "$out" | grep -i 'licen' | tail -5
                echo "ERROR: the unpatched image accepted the licence; the check would be vacuous"
                return 1
            fi
            echo "  control: the unpatched image rejects the same licence"
        fi
        return 0
    }

    registry_check "$IMAGE" accept patched || fail "licence acceptance failed for $IMAGE"
    if [ -n "$ORIGINAL" ]; then
        registry_check "$ORIGINAL" reject original || fail "the control check failed"
    fi
    echo "PATCH_OK: $IMAGE ($BINARY, mode=$MODE)"
    exit 0
fi

KEY=$("$REPO/generate-license.sh" --domain example.com --quiet) || fail "cannot generate a licence"
[ -n "$KEY" ] || fail "empty licence"

mkdir -p "$TMP/etc" "$TMP/data"
chmod 755 "$TMP"
chmod 777 "$TMP/data"
cat > "$TMP/etc/config.toml" <<EOF
[server]
hostname = "example.com"

[storage]
data = "rocksdb"
fts = "rocksdb"
blob = "rocksdb"
lookup = "rocksdb"
directory = "internal"

[store."rocksdb"]
type = "rocksdb"
path = "/opt/stalwart-mail/data"
compression = "lz4"

[directory."internal"]
type = "internal"
store = "rocksdb"

[tracer."stdout"]
type = "stdout"
level = "info"
ansi = false
enable = true

[enterprise]
license-key = "$KEY"
EOF

boot_and_log() {
    local cid
    rm -rf "$TMP/data"; mkdir -p "$TMP/data"; chmod 777 "$TMP/data"
    cid=$(docker run -d --entrypoint "$BINARY" \
        -v "$TMP/etc/config.toml":/opt/stalwart-mail/etc/config.toml:ro,Z \
        -v "$TMP/data":/opt/stalwart-mail/data:Z \
        "$1" --config /opt/stalwart-mail/etc/config.toml) || return 1
    CIDS="$CIDS $cid"
    sleep 12
    docker logs "$cid" 2>&1 | grep -i 'licens' > "$2" 2>/dev/null
    docker rm -f "$cid" >/dev/null 2>&1
    return 0
}

boot_and_log "$IMAGE" "$TMP/log-patched.txt" || fail "cannot start $IMAGE"
if grep -qi 'license key is valid' "$TMP/log-patched.txt"; then
    echo "  licence accepted at runtime"
else
    cat "$TMP/log-patched.txt"
    fail "the patched server did not accept the licence"
fi

if [ -n "$ORIGINAL" ]; then
    boot_and_log "$ORIGINAL" "$TMP/log-original.txt" || fail "cannot start $ORIGINAL"
    if grep -qi 'Failed to validate\|invalid' "$TMP/log-original.txt"; then
        echo "  control: the unpatched image rejects the same licence"
    else
        cat "$TMP/log-original.txt"
        fail "the unpatched image accepted the licence; the check would be vacuous"
    fi
fi

echo "PATCH_OK: $IMAGE ($BINARY, mode=$MODE)"
