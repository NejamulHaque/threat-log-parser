
#!/usr/bin/env bash

set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8080}"

echo "ThreatLog security smoke test"

healthy=0

for attempt in $(seq 1 30); do

    if curl -fsS \
        "$BASE_URL/api/health" \
        >/dev/null; then

        healthy=1
        break

    fi

    sleep 2

done

if [[ "$healthy" != "1" ]]; then

    echo "Health check failed"
    exit 1

fi

check_status() {

    local endpoint="$1"
    local expected="$2"
    local actual

    actual=$(curl -sS \
        -o /dev/null \
        -w "%{http_code}" \
        "$BASE_URL$endpoint")

    if [[ "$actual" != "$expected" ]]; then

        echo "FAIL: $endpoint"
        echo "Expected $expected, received $actual"
        exit 1

    fi

    echo "PASS: $endpoint -> $actual"

}

check_status "/api/health" 200

check_status "/login" 200

check_status "/" 302

check_status "/api/statistics" 401

check_status "/api/incidents" 401

check_status "/admin/audit" 302

check_status "/api/admin/audit/logs" 401

check_status "/api/admin/audit/statistics" 401

echo "Anonymous access security smoke tests passed."
