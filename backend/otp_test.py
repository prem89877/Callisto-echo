import asyncio
import base64
import getpass
import json
import os
import re
import sys
import time

import asyncpg
import httpx

API = "http://127.0.0.1:8000/api/v1"
CODEF = os.path.expanduser("~/otp_last.txt")
env = {}
for ln in open(os.path.expanduser("~/Callisto-echo/backend/.env")):
    m = re.match(r"^(SUPABASE_URL|SUPABASE_ANON_KEY|DATABASE_URL)=(.*)$", ln.strip())
    if m:
        env[m[1]] = m[2].strip().strip('"').strip("'")
H = {"apikey": env["SUPABASE_ANON_KEY"]}
P = F = 0


def chk(name, ok, extra=""):
    global P, F
    if ok:
        P += 1
    else:
        F += 1
    print(("PASS " if ok else "FAIL ") + name, extra, flush=True)


email = input("Test user email: ")
pw = getpass.getpass("Password (hidden): ")
r = httpx.post(
    env["SUPABASE_URL"] + "/auth/v1/token?grant_type=password",
    headers=H,
    json={"email": email, "password": pw},
    timeout=30,
)
tok = r.json().get("access_token")
if not tok:
    sys.exit("login failed")
pl = tok.split(".")[1]
pl += "=" * (-len(pl) % 4)
sid = json.loads(base64.urlsafe_b64decode(pl))["session_id"]
AH = {"Authorization": "Bearer " + tok}


def call(m, path, body=None, token=True):
    r = httpx.request(m, API + path, headers=AH if token else {}, json=body, timeout=60)
    try:
        j = r.json()
    except Exception:
        j = {}
    return r.status_code, j


def new_challenge():
    if os.path.exists(CODEF):
        os.remove(CODEF)
    c, j = call("POST", "/aasf/sensitive-verification/request")
    code = open(CODEF).read().strip() if os.path.exists(CODEF) else None
    return c, j, code


def verify(cid, code):
    return call("POST", "/aasf/sensitive-verification/verify", {"challenge_id": cid, "code": code})[
        0
    ]


async def dbstatus():
    dsn = env["DATABASE_URL"].replace("postgresql+asyncpg://", "postgresql://")
    con = await asyncpg.connect(dsn)
    try:
        return await con.fetchval(
            "select status from sensitive_verifications "
            "where session_id=$1::uuid order by verified_at desc limit 1",
            sid,
        )
    finally:
        await con.close()


# A: invalid code + 5-attempt lockout
c, j, code1 = new_challenge()
chk("A1 request challenge", c == 202 and code1, f"({c})")
cid1 = j.get("challenge_id")
wrong = "000000" if code1 != "000000" else "111111"
res = [verify(cid1, wrong) for _ in range(5)]
chk("A2 5 wrong codes all refused", res == [401] * 5, str(res))
c = verify(cid1, code1)
chk("A3 correct code after 5 wrong is locked out", c == 401, f"({c})")

# B: expired OTP (5 min TTL)
print("wait 62s for cooldown...", flush=True)
time.sleep(62)
c, j, code2 = new_challenge()
chk("B1 new challenge after cooldown", c == 202 and code2, f"({c})")
print("wait 305s for OTP expiry...", flush=True)
time.sleep(305)
c = verify(j.get("challenge_id"), code2)
chk("B2 correct code after 5 min expired", c == 401, f"({c})")

# C: success, replay, window not extended
c, j, code3 = new_challenge()
chk("C1 new challenge", c == 202 and code3, f"({c})")
cid3 = j.get("challenge_id")
c = verify(cid3, "000000" if code3 != "000000" else "111111")
chk("C2 one wrong code refused", c == 401, f"({c})")
c, v = call("POST", "/aasf/sensitive-verification/verify", {"challenge_id": cid3, "code": code3})
chk(
    "C3 correct code accepted, 1800s window",
    c == 200 and v.get("status") == "ACTIVE" and v.get("window_seconds") == 1800,
    f"({c})",
)
e1 = v.get("expires_at")
c = verify(cid3, code3)
chk("C4 replay of used code refused", c == 401, f"({c})")
for i in range(3):
    time.sleep(5)
    c, j = call("POST", "/aasf/sensitive-verification/request")
    chk(
        f"C5.{i + 1} repeat use keeps same expires_at",
        c == 202 and j.get("status") == "ACTIVE" and j.get("expires_at") == e1,
        f"({c})",
    )

# D: logout revokes
s0 = asyncio.run(dbstatus())
chk("D1 DB status ACTIVE before logout", s0 == "ACTIVE", f"({s0})")
c, _ = call("POST", "/auth/logout")
chk("D2 logout 204", c == 204, f"({c})")
s1 = asyncio.run(dbstatus())
chk("D3 DB status REVOKED after logout", s1 == "REVOKED", f"({s1})")
c, _ = call("POST", "/aasf/sensitive-verification/request")
chk("D4 old token refused after logout", c == 401, f"({c})")
print(f"\nRESULT: {P} passed, {F} failed")
