# Topic: Single-Use JWT Replay & 1-Minute Refresh Timer
# Keywords/Synonyms: JWT Replay Guard, SHA-256 Ledger, 60s Pre-Expiry Refresh Timer
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [13]

import os, json, time, hashlib, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REFRESH_LEAD_SEC = int(os.getenv("REFRESH_LEAD_SECONDS", "60"))

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def register_single_use_jwt(jwt_token, spent_hashes):
    digest = hashlib.sha256(jwt_token.encode("utf-8")).hexdigest()
    if digest in spent_hashes:
        raise PermissionError("Replay blocked: CreateTokenWithIAM accepts each JWT only once.")
    spent_hashes.add(digest)
    return digest

def compute_refresh_schedule(cred_exp_epoch, now_epoch=None):
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    remaining = cred_exp_epoch - now
    if remaining <= 0:
        return {"status": "EXPIRED", "trigger_refresh_now": True, "delay_sec": 0}
    delay = max(0, remaining - REFRESH_LEAD_SEC)
    return {
        "status": "ACTIVE",
        "remaining_sec": remaining,
        "lead_buffer_sec": REFRESH_LEAD_SEC,
        "trigger_refresh_now": delay == 0,
        "next_refresh_in_sec": delay
    }

def cleanup_resources(spent_hashes, schedule_cache):
    spent_hashes.clear()
    schedule_cache.clear()
    print("[CLEANUP] Purged single-use JWT hash ledger and refresh timer state.")

def main():
    sts = boto3.client("sts", region_name=REGION)
    spent_hashes = set()
    schedule = {}
    sample_jwt = os.getenv("JWT", "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig")
    exp_ts = int(os.getenv("STS_EXP_EPOCH", str(int(time.time()) + 900)))
    try:
        acct = verify_account_lock(sts)
        h = register_single_use_jwt(sample_jwt, spent_hashes)
        schedule = compute_refresh_schedule(exp_ts)
        print(json.dumps({"owner": OWNER, "account": acct, "jwt_sha256_prefix": h[:12], "timer": schedule}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(spent_hashes, schedule)

if __name__ == "__main__":
    main()
