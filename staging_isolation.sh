#!/usr/bin/env bash
# CALLISTO ECHO - two-user isolation + forged-ID test (STAGING ONLY, test users only)
# Needs: curl, jq, oathtool (pkg install jq oathtool)
# Backend running: cd backend && python run.py
# User A = existing test user (TOTP secret in ~/.totp_secret). User B = a second test user
# (Supabase Dashboard > Authentication > Users > Add user, Auto Confirm ON). TOTP is enrolled
# for B automatically and its secret saved to ~/.totp_secret_b.

API="${API:-http://localhost:8000/api/v1}"
cd "$(dirname "$0")" 2>/dev/null || true
ENVF="${ENVF:-./backend/.env}"
[ -f "$ENVF" ] || ENVF="../backend/.env"
if [ -f "$ENVF" ]; then
  while IFS='=' read -r k v; do
    case "$k" in SUPABASE_URL|SUPABASE_ANON_KEY|FRONTEND_URL) export "$k=${v//\"/}";; esac
  done < <(grep -E '^(SUPABASE_URL|SUPABASE_ANON_KEY|FRONTEND_URL)=' "$ENVF")
fi
: "${SUPABASE_URL:?set SUPABASE_URL}"; : "${SUPABASE_ANON_KEY:?set SUPABASE_ANON_KEY}"
ORIGIN="${FRONTEND_URL:-http://localhost:3000}"
OUT="${TMPDIR:-$HOME}/iso_out.json"
SECRET_A="${SECRET_A:-$HOME/.totp_secret}"
SECRET_B="${SECRET_B:-$HOME/.totp_secret_b}"
H=(-H "apikey: $SUPABASE_ANON_KEY" -H 'Content-Type: application/json')

if [ -z "${EMAIL_A:-}" ]; then read -rp "User A email: " EMAIL_A; fi
if [ -z "${PASS_A:-}" ]; then read -rsp "User A password: " PASS_A; echo; fi
if [ -z "${EMAIL_B:-}" ]; then read -rp "User B email: " EMAIL_B; fi
if [ -z "${PASS_B:-}" ]; then read -rsp "User B password: " PASS_B; echo; fi

PASSN=0; FAILN=0
ok()  { echo "PASS  $1 ${2:-}"; PASSN=$((PASSN+1)); }
bad() { echo "FAIL  $1 ${2:-}"; FAILN=$((FAILN+1)); }
check() { if [ "$2" = "$3" ]; then ok "$1" "($3)"; else bad "$1" "expected $2 got $3 ${4:-}"; fi; }
has() { case "$1" in *"$2"*) return 0;; *) return 1;; esac; }

req() { # METHOD PATH TOKEN ORIGIN_OR_- [BODY]  -> CODE, BODY_OUT   (backend API)
  local m=$1 p=$2 t=$3 o=$4 b=${5:-}
  local a=(-s -o "$OUT" -w '%{http_code}' -X "$m" "$API$p" -H 'Content-Type: application/json')
  [ "$t" != "-" ] && a+=(-H "Authorization: Bearer $t")
  [ "$o" != "-" ] && a+=(-H "Origin: $o")
  [ -n "$b" ] && a+=(-d "$b")
  CODE=$(curl "${a[@]}"); BODY_OUT=$(cat "$OUT")
}
rest() { # METHOD PATH TOKEN [BODY]  -> RCODE, RBODY   (Supabase PostgREST)
  local m=$1 p=$2 t=$3 b=${4:-}
  local a=(-s -o "$OUT" -w '%{http_code}' -X "$m" "$SUPABASE_URL/rest/v1/$p" "${H[@]}" \
           -H "Authorization: Bearer $t" -H 'Prefer: return=representation')
  [ -n "$b" ] && a+=(-d "$b")
  RCODE=$(curl "${a[@]}"); RBODY=$(cat "$OUT")
}
denied_write() { # name needle  (uses RCODE/RBODY): denied = 401/403, or 2xx with empty result and no needle
  case "$RCODE" in
    401|403) ok "$1" "(HTTP $RCODE)";;
    2*) if has "$RBODY" "$2"; then bad "$1" "HTTP $RCODE modified/returned the row"
        elif [ "$RBODY" = "[]" ] || [ -z "$RBODY" ]; then ok "$1" "(HTTP $RCODE, 0 rows)"
        else bad "$1" "HTTP $RCODE body: ${RBODY:0:120}"; fi;;
    *) bad "$1" "HTTP $RCODE ${RBODY:0:120}";;
  esac
}

aal2() { # email password secretfile -> prints AAL2 access token
  local e=$1 p=$2 sf=$3 t fid cid r secret
  t=$(curl -s -X POST "$SUPABASE_URL/auth/v1/token?grant_type=password" "${H[@]}" \
      -d "$(jq -n --arg e "$e" --arg p "$p" '{email:$e,password:$p}')" | jq -r '.access_token // empty')
  [ -n "$t" ] || { echo "login failed for $e" >&2; return 1; }
  fid=$(curl -s "$SUPABASE_URL/auth/v1/user" "${H[@]}" -H "Authorization: Bearer $t" \
      | jq -r '[.factors[]? | select(.factor_type=="totp" and .status=="verified")][0].id // empty')
  if [ -z "$fid" ]; then
    r=$(curl -s -X POST "$SUPABASE_URL/auth/v1/factors" "${H[@]}" -H "Authorization: Bearer $t" \
        -d "{\"factor_type\":\"totp\",\"friendly_name\":\"iso-$(date +%s)\"}")
    fid=$(echo "$r" | jq -r '.id // empty'); secret=$(echo "$r" | jq -r '.totp.secret // empty')
    if [ -z "$fid" ] || [ -z "$secret" ]; then
      echo "TOTP enroll failed for $e: $(echo "$r" | jq -r '.msg // .message // .')" >&2; return 1
    fi
    echo "$secret" > "$sf"; chmod 600 "$sf"
  fi
  [ -f "$sf" ] || { echo "missing TOTP secret file $sf for $e" >&2; return 1; }
  cid=$(curl -s -X POST "$SUPABASE_URL/auth/v1/factors/$fid/challenge" "${H[@]}" \
        -H "Authorization: Bearer $t" | jq -r '.id // empty')
  curl -s -X POST "$SUPABASE_URL/auth/v1/factors/$fid/verify" "${H[@]}" -H "Authorization: Bearer $t" \
    -d "$(jq -n --arg c "$cid" --arg v "$(oathtool --totp -b "$(cat "$sf")")" '{challenge_id:$c,code:$v}')" \
    | jq -r '.access_token // empty'
}
uid_of() { curl -s "$SUPABASE_URL/auth/v1/user" "${H[@]}" -H "Authorization: Bearer $1" | jq -r '.id // empty'; }

echo "== 0. Login both users (AAL2)"
TA=$(aal2 "$EMAIL_A" "$PASS_A" "$SECRET_A"); [ -n "$TA" ] || { echo "ABORT: user A AAL2 failed"; exit 1; }
TB=$(aal2 "$EMAIL_B" "$PASS_B" "$SECRET_B"); [ -n "$TB" ] || { echo "ABORT: user B AAL2 failed"; exit 1; }
UA=$(uid_of "$TA"); UB=$(uid_of "$TB")
[ -n "$UA" ] && [ -n "$UB" ] || { echo "ABORT: could not read user ids"; exit 1; }
[ "$UA" != "$UB" ] || { echo "ABORT: A and B are the same user"; exit 1; }
echo "      A=${UA:0:8}...  B=${UB:0:8}..."

RUN="iso-$(date +%s)"; TARGET="https://example.com/booking"

echo "== 1. User A creates data"
req POST /aasf/grants "$TA" "$ORIGIN" "$(jq -n --arg r "$RUN" --arg t "$TARGET" \
  '{wore_run_id:$r,execution_step_id:"s1",original_user_instruction:"isolation test",authorized_actions:["final_booking"],target:$t}')"
check "A grant created" 201 "$CODE"
req POST /aasf/approvals "$TA" "$ORIGIN" "$(jq -n --arg r "$RUN" --arg t "$TARGET" \
  '{wore_run_id:$r,execution_step_id:"s1",action:"final_booking",target:$t,parameters:{account:"test",amount:100,currency:"INR"}}')"
check "A approval requested" 201 "$CODE"
AID=$(echo "$BODY_OUT" | jq -r '.approval_id // empty'); FP=$(echo "$BODY_OUT" | jq -r '.parameter_fingerprint // empty')
req POST "/aasf/approvals/$AID/approve" "$TA" "$ORIGIN" "$(jq -n --arg f "$FP" '{parameter_fingerprint:$f}')"
check "A approve" 200 "$CODE"
req POST /aasf/standing-approvals "$TA" "$ORIGIN" '{"actions":["budget_check"],"target":"https://example.com","max_uses":3,"ttl_seconds":600}'
check "A standing approval created" 201 "$CODE"; SID=$(echo "$BODY_OUT" | jq -r '.standing_approval_id // empty')
req GET "/aasf/approvals/$AID" "$TA" -; check "A reads own approval" 200 "$CODE"

echo "== 2. User B vs A's IDs through the backend API"
req GET "/aasf/approvals/$AID" "$TB" -;                          check "B read A's approval" 404 "$CODE"
req POST "/aasf/approvals/$AID/approve" "$TB" "$ORIGIN" "$(jq -n --arg f "$FP" '{parameter_fingerprint:$f}')"
check "B approve A's approval" 404 "$CODE"
req POST "/aasf/approvals/$AID/revoke" "$TB" "$ORIGIN" "$(jq -n --arg f "$FP" '{parameter_fingerprint:$f}')"
check "B revoke A's approval" 404 "$CODE"
req DELETE "/aasf/standing-approvals/$SID" "$TB" "$ORIGIN";      check "B delete A's standing approval" 404 "$CODE"
req GET /ledger/actions "$TB" -
if [ "$CODE" = "200" ] && ! has "$BODY_OUT" "$UA"; then ok "B ledger list has no A data" "(200)"; else bad "B ledger list" "HTTP $CODE"; fi
req POST /aasf/approvals "$TB" "$ORIGIN" "$(jq -n --arg r "$RUN" --arg t "$TARGET" \
  '{wore_run_id:$r,execution_step_id:"s1",action:"final_booking",target:$t}')"
check "B approval on A's run/step (no grant)" 403 "$CODE"
req POST /aasf/grants "$TB" "$ORIGIN" "$(jq -n --arg r "$RUN" --arg t "$TARGET" --arg u "$UA" \
  '{user_id:$u,wore_run_id:$r,execution_step_id:"s9",original_user_instruction:"forged",authorized_actions:["final_booking"],target:$t}')"
check "B grant with forged user_id field" 422 "$CODE"
req POST /aasf/approvals "$TB" "$ORIGIN" "$(jq -n --arg r "$RUN" --arg t "$TARGET" --arg u "$UA" \
  '{user_id:$u,wore_run_id:$r,execution_step_id:"s1",action:"final_booking",target:$t}')"
check "B approval with forged user_id field" 422 "$CODE"
req GET "/aasf/approvals/$AID" - -;                              check "no token" 401 "$CODE"
req GET "/aasf/approvals/$AID" "not.a.token" -;                  check "garbage token" 401 "$CODE"

echo "== 3. Direct REST reads (PostgREST)"
rest GET "aasf_approval_records?id=eq.$AID&select=id,status" "$TA"
if has "$RBODY" "$AID"; then ok "A reads own approval via REST" "(HTTP $RCODE)"; else bad "A reads own approval via REST" "HTTP $RCODE ${RBODY:0:100}"; fi
rest GET "aasf_authorization_grants?select=id,user_id" "$TA"
if has "$RBODY" "$UA"; then ok "A reads own grants via REST" "(HTTP $RCODE)"; else bad "A reads own grants via REST" "HTTP $RCODE ${RBODY:0:100}"; fi
rest GET "aasf_approval_records?id=eq.$AID&select=id" "$TB"
if has "$RBODY" "$AID"; then bad "B reads A's approval via REST" "LEAK"; else ok "B cannot read A's approval via REST" "(HTTP $RCODE)"; fi
TABLES="profiles user_preferences chat_conversations chat_messages tasks task_checkpoints browser_profiles connected_accounts memory_records payment_records booking_orders sensitive_documents audit_logs action_intent_ledger email_otp_challenges sensitive_verifications data_classification_records aasf_human_approvals aasf_action_intents aasf_authorization_grants aasf_approval_records aasf_standing_approvals aasf_notification_intents aasf_notification_delivery_feedback security_consents administrative_access_events security_audit_events"
for t in $TABLES; do
  rest GET "$t?select=*&limit=100" "$TB"
  if has "$RBODY" "$UA"; then bad "B reads $t" "LEAK of A's user id (HTTP $RCODE)"; else ok "B reads $t has no A data" "(HTTP $RCODE)"; fi
done

echo "== 4. Direct REST forged writes"
for t in aasf_approval_records aasf_authorization_grants aasf_standing_approvals action_intent_ledger; do
  rest POST "$t" "$TB" "$(jq -n --arg u "$UA" '{user_id:$u}')"
  check "B POST $t with user_id=A" 403 "$RCODE" "${RBODY:0:100}"
done
rest PATCH "aasf_approval_records?id=eq.$AID" "$TB" '{"status":"REVOKED"}'; denied_write "B PATCH A's approval" "$AID"
rest DELETE "aasf_approval_records?id=eq.$AID" "$TB";                       denied_write "B DELETE A's approval" "$AID"
rest PATCH "aasf_approval_records?id=eq.$AID" "$TA" '{"status":"REVOKED"}'; denied_write "A direct PATCH of own approval (backend-only)" "$AID"
rest GET "aasf_approval_records?id=eq.$AID&select=status" "$TA"
ST=$(echo "$RBODY" | jq -r '.[0].status // empty' 2>/dev/null)
check "A's approval unchanged after all attacks" APPROVED "$ST"

echo "== 5. Cleanup"
req DELETE "/aasf/standing-approvals/$SID" "$TA" "$ORIGIN"; check "A standing approval revoked" 200 "$CODE"

echo; echo "RESULT: $PASSN passed, $FAILN failed"
rm -f "$OUT"
[ "$FAILN" -eq 0 ]
