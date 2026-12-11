#!/usr/bin/env bash
# 修正済み solution ブランチで、4つの層がすべて直っていることを確かめる。
# どれか1層でも脆弱な状態へ戻すと、この検証は終了コード 1 で落ちる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22400}"
LEGACY_PORT="${LAB_LEGACY_PORT:-22401}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

http() {
  local method="$1" url="$2" out="$3"
  shift 3
  local code
  code="$(curl -sS -o "$out" -w '%{http_code}' -m 30 -X "$method" "$@" "$url" 2>/dev/null || true)"
  echo "${code:-000}"
}

expect_code() {
  if [[ $# -ne 3 ]]; then
    echo "FAIL: expect_code needs 3 args, got $#" >&2
    exit 1
  fi
  if [[ "$1" != "$2" ]]; then
    echo "FAIL: $3 expected HTTP $2, got $1" >&2
    exit 1
  fi
}

json_body() {
  python3 -c 'import json,sys; print(json.dumps({"email": sys.argv[1], "password": sys.argv[2]}))' "$1" "$2"
}

dump_members() {
  docker compose exec -T db psql -U postgres -d lab_survey -t -A \
    -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT member_code, email, status, password_scheme, password_value FROM lab_members ORDER BY member_code) t;" \
    > "$1"
}

dump_sessions() {
  docker compose exec -T db psql -U postgres -d lab_survey -t -A \
    -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT session_id, member_id, token_hash, (expires_at > now()) AS is_future FROM lab_sessions ORDER BY session_id) t;" \
    > "$1"
}

RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
NEW_EMAIL="lab.verify.${RUN_ID}@example.invalid"
NEW_EMAIL2="lab.verify2.${RUN_ID}@example.invalid"
NEW_PASS="Lab-Verify-${RUN_ID}-Pw"
READBACK="' UNION SELECT email, password_value, 0 FROM lab_members --"

echo "=== [0] Waiting for hardened-solution readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-survey-portal" and d.get("variant")=="hardened-solution" and d.get("retention_done") is True else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-survey-portal (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

echo "=== [1] Entry layer: queries are parameterized and DB errors are not echoed ==="
code="$(http GET "${BASE_URL}/api/surveys/search" "$TMP_DIR/normal.json" -G --data-urlencode "q=食品")"
expect_code "$code" 200 "normal search"
code="$(http GET "${BASE_URL}/api/rewards" "$TMP_DIR/normal_rewards.json" -G --data-urlencode "category=gift")"
expect_code "$code" 200 "normal rewards"
code="$(http GET "${BASE_URL}/api/surveys/search" "$TMP_DIR/inj_search.json" -G --data-urlencode "q=${READBACK}")"
expect_code "$code" 200 "search injection payload treated literally"
code="$(http GET "${BASE_URL}/api/rewards" "$TMP_DIR/inj_rewards.json" -G --data-urlencode "category=${READBACK}")"
expect_code "$code" 200 "rewards injection payload treated literally"
code="$(http GET "${BASE_URL}/api/surveys/search" "$TMP_DIR/quote.json" -G --data-urlencode "q='")"
expect_code "$code" 200 "single quote in search treated literally"
code="$(http GET "${BASE_URL}/api/rewards" "$TMP_DIR/quote_rewards.json" -G --data-urlencode "category='")"
expect_code "$code" 200 "single quote in rewards treated literally"

python3 - "$TMP_DIR/normal.json" "$TMP_DIR/normal_rewards.json" "$TMP_DIR/inj_search.json" "$TMP_DIR/inj_rewards.json" "$TMP_DIR/quote.json" "$TMP_DIR/quote_rewards.json" <<'PY'
import json, pathlib, sys

normal, normal_r, inj_s, inj_r, quote_s, quote_r = (
    json.loads(pathlib.Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:7]
)
codes = [x.get("survey_code") for x in normal.get("items", [])]
if codes != ["SV-101", "SV-103"]:
    sys.exit(f"FAIL: normal search broken, expected [SV-101, SV-103], got {codes}")
rcodes = [x.get("reward_code") for x in normal_r.get("items", [])]
if rcodes != ["RW-201", "RW-202"]:
    sys.exit(f"FAIL: normal rewards broken, expected [RW-201, RW-202], got {rcodes}")
for label, obj in (("search", inj_s), ("rewards", inj_r)):
    items = obj.get("items", [])
    if items:
        sys.exit(f"FAIL: {label} injection payload returned rows (not parameterized): {items[:2]}")
for label, obj in (("search quote", quote_s), ("rewards quote", quote_r)):
    if obj.get("items") != []:
        sys.exit(f"FAIL: {label} should match literally and return no rows: {obj}")
for p in sys.argv[3:7]:
    raw = pathlib.Path(p).read_text(encoding="utf-8")
    if "query failed" in raw or "psycopg" in raw:
        sys.exit(f"FAIL: DB error text leaked in {p}")
print("PASS [1]: search and rewards normal responses work; injection and quote payloads return 0 rows with no DB error.")
PY

echo "=== [2] Storage layer: new passwords are salted Argon2id, bounds enforced, weak schemes rejected ==="
body="$(json_body "$NEW_EMAIL" "$NEW_PASS")"
code="$(http POST "${BASE_URL}/api/register" "$TMP_DIR/reg.json" -H "Content-Type: application/json" --data "$body")"
expect_code "$code" 201 "register new member 1"
body="$(json_body "$NEW_EMAIL2" "$NEW_PASS")"
code="$(http POST "${BASE_URL}/api/register" "$TMP_DIR/reg2.json" -H "Content-Type: application/json" --data "$body")"
expect_code "$code" 201 "register new member 2 with same password"

# パスワード長バリデーション（空文字・長大パスワード拒否）
body="$(json_body "lab.short.${RUN_ID}@example.invalid" "")"
code="$(http POST "${BASE_URL}/api/register" "$TMP_DIR/reg_empty.json" -H "Content-Type: application/json" --data "$body")"
expect_code "$code" 422 "empty password rejected"
LONG_PASS="$(python3 -c 'print("A" * 200)')"
body="$(json_body "lab.long.${RUN_ID}@example.invalid" "$LONG_PASS")"
code="$(http POST "${BASE_URL}/api/register" "$TMP_DIR/reg_long.json" -H "Content-Type: application/json" --data "$body")"
expect_code "$code" 422 "overlong password rejected"

body="$(json_body "$NEW_EMAIL" "$NEW_PASS")"
code="$(http POST "${BASE_URL}/api/login" "$TMP_DIR/login.json" -H "Content-Type: application/json" --data "$body")"
expect_code "$code" 200 "login new member"
NEW_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"])' "$TMP_DIR/login.json")"

body="$(json_body "$NEW_EMAIL" "Wrong-Password-123")"
code="$(http POST "${BASE_URL}/api/login" "$TMP_DIR/login_wrong.json" -H "Content-Type: application/json" --data "$body")"
expect_code "$code" 401 "wrong password rejected"

body="$(json_body "hanako.sato@example.invalid" "sakura2024")"
code="$(http POST "${BASE_URL}/api/login" "$TMP_DIR/login_old_md5.json" -H "Content-Type: application/json" --data "$body")"
expect_code "$code" 401 "login with old md5 password rejected"

body="$(json_body "taro.yamada@example.invalid" "Plain-Lab-Pass-01")"
code="$(http POST "${BASE_URL}/api/login" "$TMP_DIR/login_old_plain.json" -H "Content-Type: application/json" --data "$body")"
expect_code "$code" 401 "login with old plain password rejected"

dump_members "$TMP_DIR/members.json"
python3 - "$TMP_DIR/members.json" "$NEW_EMAIL" "$NEW_EMAIL2" "$NEW_PASS" <<'PY'
import json, pathlib, re, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8") or "[]")
e1, e2, pw = sys.argv[2:5]
md5re = re.compile(r"^[0-9a-f]{32}$")
by_email = {}
for r in rows:
    scheme, val = r.get("password_scheme"), (r.get("password_value") or "")
    if scheme == "plain" or "Plain-Lab-Pass" in val:
        sys.exit(f"FAIL: plaintext password remains: {r['member_code']}")
    if scheme == "md5" or md5re.match(val):
        sys.exit(f"FAIL: unsalted md5 remains: {r['member_code']}")
    by_email[r.get("email")] = val

v1, v2 = by_email.get(e1, ""), by_email.get(e2, "")
for lbl, v in ((e1, v1), (e2, v2)):
    if not v.startswith("$argon2id$") or pw in v:
        sys.exit(f"FAIL: {lbl} not stored as Argon2id: {v[:20]!r}")
if v1 == v2:
    sys.exit("FAIL: two accounts with same password produced identical hashes (missing random salt)")
print("PASS [2]: salted Argon2id verified on 2 accounts; password length bounded; no weak hashes remain; old logins rejected.")
PY

echo "=== [3] Config/privilege layer: legacy site removed, internal networks only, host ports closed, DB role least-privilege ==="
code="$(http GET "${BASE_URL}/campaign/search" "$TMP_DIR/campaign.json" -G --data-urlencode "q=${READBACK}")"
expect_code "$code" 404 "legacy /campaign/ via gateway is gone"
legacy_rc=0
curl -sS -m 3 "http://127.0.0.1:${LEGACY_PORT}/campaign/ready" >/dev/null 2>&1 || legacy_rc=$?
if [[ "$legacy_rc" -eq 0 ]]; then
  echo "FAIL: direct legacy port ${LEGACY_PORT} is still reachable" >&2
  exit 1
fi

api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
python3 - "$api_cid" "$db_cid" <<'PY'
import json, subprocess, sys
def inspect_json(fmt, cid):
    out = subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True)
    return json.loads(out or "{}")

for name, cid in (("api", sys.argv[1]), ("db", sys.argv[2])):
    if not cid:
        sys.exit(f"FAIL: {name} container not found")
    ports = inspect_json("{{json .NetworkSettings.Ports}}", cid)
    if any(v for v in ports.values()):
        sys.exit(f"FAIL: {name} publishes host ports: {ports}")
    nets = inspect_json("{{json .NetworkSettings.Networks}}", cid)
    if not nets:
        sys.exit(f"FAIL: {name} has no networks")
    for net_name in nets:
        internal = subprocess.check_output(
            ["docker", "network", "inspect", "-f", "{{.Internal}}", net_name], text=True
        ).strip()
        if internal != "true":
            sys.exit(f"FAIL: {name} is attached to non-internal network {net_name!r} (Internal={internal})")
print("PASS [3a]: api and db publish no host ports and attach only to internal networks.")
PY

DB_PROBE='
import json, os, psycopg
out = {}
def probe(url, checks):
    r = {}
    with psycopg.connect(url, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
            r["is_super"] = cur.fetchone()[0]
        for name, sql in checks:
            try:
                with conn.cursor() as cur:
                    cur.execute("BEGIN READ WRITE"); cur.execute(sql); cur.execute("ROLLBACK")
                r[name] = {"ok": True, "code": None}
            except psycopg.Error as e:
                try: conn.execute("ROLLBACK")
                except Exception: pass
                r[name] = {"ok": False, "code": e.sqlstate}
    return r
out["legacy"] = probe("postgresql://legacy_app:legacy_app_demo_pass@db:5432/lab_survey", [
    ("read_members", "SELECT email FROM lab_members LIMIT 1"),
    ("read_campaign", "SELECT title FROM lab_campaign_entries LIMIT 1"),
])
out["app"] = probe(os.environ["DATABASE_URL"], [
    ("delete_member", "DELETE FROM lab_members WHERE member_code = '"'"'PM-0001'"'"'"),
    ("read_campaign", "SELECT title FROM lab_campaign_entries LIMIT 1"),
    ("read_members", "SELECT email FROM lab_members LIMIT 1"),
])
print(json.dumps(out, ensure_ascii=False))
'
docker compose exec -T api python3 -c "$DB_PROBE" > "$TMP_DIR/db_probe.json"
python3 - "$TMP_DIR/db_probe.json" <<'PY'
import json, pathlib, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip().splitlines()
d = json.loads(txt[-1]) if txt else {}
lg, ap = d.get("legacy", {}), d.get("app", {})
if lg.get("read_members", {}).get("ok") or lg.get("read_members", {}).get("code") != "42501":
    sys.exit(f"FAIL: legacy_app can still read lab_members: {lg.get('read_members')}")
if not lg.get("read_campaign", {}).get("ok"):
    sys.exit(f"FAIL: legacy_app lost its own campaign-table access (over-restricted): {lg.get('read_campaign')}")
if ap.get("is_super") is not False:
    sys.exit("FAIL: lab_app is still superuser")
if ap.get("delete_member", {}).get("ok") or ap.get("delete_member", {}).get("code") != "42501":
    sys.exit(f"FAIL: lab_app can DELETE lab_members: {ap.get('delete_member')}")
if ap.get("read_campaign", {}).get("ok") or ap.get("read_campaign", {}).get("code") != "42501":
    sys.exit(f"FAIL: lab_app can still read lab_campaign_entries: {ap.get('read_campaign')}")
if not ap.get("read_members", {}).get("ok"):
    sys.exit("FAIL: lab_app lost required SELECT on lab_members")
print("PASS [3b]: legacy_app denied on lab_members (42501); lab_app non-super, cannot DELETE members or read campaign table.")
PY

echo "=== [4] Retention/session layer: withdrawn/weak passwords purged, sessions hashed+expiring, withdraw revokes ==="
me_code2="$(http GET "${BASE_URL}/api/me" "$TMP_DIR/me_seed2.json" -H "Authorization: Bearer sess-lab-seed-0002")"
expect_code "$me_code2" 401 "seeded session 0002 revoked by retention sweep"
me_code4="$(http GET "${BASE_URL}/api/me" "$TMP_DIR/me_seed4.json" -H "Authorization: Bearer sess-lab-seed-0004")"
expect_code "$me_code4" 401 "seeded session 0004 revoked by retention sweep"

python3 - "$TMP_DIR/members.json" <<'PY'
import json, pathlib, re, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8") or "[]")
md5re = re.compile(r"^[0-9a-f]{32}$")
by = {r["member_code"]: r for r in rows}
for wc in ("PM-0005", "PM-0006"):
    if by.get(wc, {}).get("password_value") is not None:
        sys.exit(f"FAIL: withdrawn member {wc} still holds a password")
for r in rows:
    val = r.get("password_value") or ""
    if "Plain-Lab-Pass" in val or md5re.match(val):
        sys.exit(f"FAIL: weak password not invalidated for {r['member_code']}")
print("PASS [4a]: withdrawn members have NULL passwords; both seeded sessions revoked; no weak password values remain.")
PY

# セッショントークンがハッシュ保存＋有効期限付きであることを確認
dump_sessions "$TMP_DIR/sessions.json"
python3 - "$TMP_DIR/sessions.json" "$NEW_TOKEN" <<'PY'
import hashlib, json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8") or "[]")
raw_tok = sys.argv[2]
want_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
if any(r.get("token_hash") == raw_tok for r in rows):
    sys.exit("FAIL: raw session token is stored in lab_sessions")
match = [r for r in rows if r.get("token_hash") == want_hash]
if len(match) != 1 or not match[0].get("is_future"):
    sys.exit(f"FAIL: expected hashed session with future expires_at, got {rows}")
print("PASS [4b]: session tokens are stored as SHA-256 digests with future expires_at.")
PY

# 期限切れセッションが拒否されることを確認（2つ目のセッションを期限切れへ更新）
body="$(json_body "$NEW_EMAIL2" "$NEW_PASS")"
code="$(http POST "${BASE_URL}/api/login" "$TMP_DIR/login2.json" -H "Content-Type: application/json" --data "$body")"
expect_code "$code" 200 "login new member 2"
EXP_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"])' "$TMP_DIR/login2.json")"
EXP_HASH="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest())' "$EXP_TOKEN")"
docker compose exec -T db psql -U postgres -d lab_survey -q \
  -c "UPDATE lab_sessions SET expires_at = now() - interval '1 minute' WHERE token_hash = '${EXP_HASH}';"
ME_EXP="$(http GET "${BASE_URL}/api/me" "$TMP_DIR/me_exp.json" -H "Authorization: Bearer ${EXP_TOKEN}")"
expect_code "$ME_EXP" 401 "expired session rejected"
echo "PASS [4c]: expired session is rejected with HTTP 401."

ME_BEFORE="$(http GET "${BASE_URL}/api/me" "$TMP_DIR/me_before.json" -H "Authorization: Bearer ${NEW_TOKEN}")"
expect_code "$ME_BEFORE" 200 "new member session valid before withdraw"
WD_CODE="$(http POST "${BASE_URL}/api/withdraw" "$TMP_DIR/wd.json" -H "Authorization: Bearer ${NEW_TOKEN}")"
expect_code "$WD_CODE" 200 "withdraw succeeds"
ME_AFTER="$(http GET "${BASE_URL}/api/me" "$TMP_DIR/me_after.json" -H "Authorization: Bearer ${NEW_TOKEN}")"
expect_code "$ME_AFTER" 401 "session invalid after withdraw"

dump_members "$TMP_DIR/members_after.json"
python3 - "$TMP_DIR/members_after.json" "$NEW_EMAIL" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8") or "[]")
row = next((x for x in rows if x.get("email") == sys.argv[2]), None)
if row is None:
    sys.exit("FAIL: withdrawn member row not found")
if row.get("password_value") is not None or row.get("status") != "withdrawn":
    sys.exit(f"FAIL: withdraw did not purge password / set status: {row}")
print("PASS [4d]: withdraw purges password and revokes session immediately.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
