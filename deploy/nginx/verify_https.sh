#!/bin/bash
set -u
echo "healthz_local: $(curl -s http://127.0.0.1:8000/healthz)"
echo "root_443: $(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1/)"
set -a
. /opt/skillwall/.env
set +a
BODY=$(python3 -c 'import json,os;print(json.dumps({"username":os.environ["AUTH_USERNAME"],"password":os.environ["AUTH_PASSWORD"]}))')
TOKEN=$(curl -sk -X POST https://127.0.0.1/api/auth/login -H 'Content-Type: application/json' -d "$BODY" \
  | python3 -c 'import sys,json;print(json.load(sys.stdin).get("access_token",""))')
echo "token_len: ${#TOKEN}"
echo "skills_auth: $(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" https://127.0.0.1/api/skills)"
echo "skills_body_len: $(curl -sk -H "Authorization: Bearer $TOKEN" https://127.0.0.1/api/skills | wc -c)"
echo "audit_verify: $(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" https://127.0.0.1/api/audit/verify)"