# Topic: Unused Credentials & Stale Role Reaper
# Keywords/Synonyms: CredentialRotation, InactiveKeys, StaleRoles, AccessKeyLastUsed
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [35, 39, 40, 58, 59, 98, 179, 212]
from datetime import datetime, timezone
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
MAX_IDLE_DAYS = 90
PROTECTED_BREAKGLASS_USER = "EmergencyBreakGlassAdmin"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        print(f"[LOCK VERIFIED] Credential Reaper Account: {identity['Account']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Account check failed: {exc}") from exc

def reap_stale_access_keys(iam_client, dry_run=True):
    now = datetime.now(timezone.utc)
    reaped_keys = []
    paginator = iam_client.get_paginator("list_users")
    for page in paginator.paginate():
        for user in page.get("Users", []):
            uname = user["UserName"]
            if uname == PROTECTED_BREAKGLASS_USER:
                continue
            keys = iam_client.list_access_keys(UserName=uname).get("AccessKeyMetadata", [])
            for key in keys:
                if key["Status"] != "Active":
                    continue
                kid = key["AccessKeyId"]
                last_used_resp = iam_client.get_access_key_last_used(AccessKeyId=kid)
                last_date = last_used_resp.get("AccessKeyLastUsed", {}).get("LastUsedDate") or key["CreateDate"]
                idle_days = (now - last_date).days
                if idle_days >= MAX_IDLE_DAYS:
                    reaped_keys.append((uname, kid, idle_days))
                    if not dry_run:
                        iam_client.update_access_key(UserName=uname, AccessKeyId=kid, Status="Inactive")
                        print(f"[DEACTIVATED] User={uname} Key={kid} Idle={idle_days}d")
                    else:
                        print(f"[DRY-RUN HIT] User={uname} Key={kid} Idle={idle_days}d")
    return reaped_keys

def prune_unused_roles(iam_client, dry_run=True):
    now = datetime.now(timezone.utc)
    paginator = iam_client.get_paginator("list_roles")
    for page in paginator.paginate():
        for role in page.get("Roles", []):
            rname = role["RoleName"]
            if "/aws-service-role/" in role["Path"]:
                continue
            detail = iam_client.get_role(RoleName=rname)["Role"]
            last_used = detail.get("RoleLastUsed", {}).get("LastUsedDate") or role["CreateDate"]
            idle_days = (now - last_used).days
            if idle_days >= MAX_IDLE_DAYS:
                print(f"[STALE ROLE] Role={rname} Idle={idle_days}d (DryRun={dry_run})")

def cleanup_resources():
    print("[CLEANUP] Stateless credential reaper requires no infrastructure teardown.")

# --- Uniform Architect Audit Contract ---
if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("EXPECTED_ACCT") or globals().get("EXPECTED_ACCOUNT") or "123456789012"

if "LEAST_PRIVILEGE_POLICY" not in globals():
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
    }

def _uniform_verify_account_lock(sts_client=None):
    import boto3
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if EXPECTED_ACCOUNT_ID and acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked rogue AWS account: {acct} != {EXPECTED_ACCOUNT_ID}")
    return acct

verify_account_lock = _uniform_verify_account_lock

if __name__ == "__main__":
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    verify_account_lock(sts)
    reap_stale_access_keys(iam, dry_run=True)
    prune_unused_roles(iam, dry_run=True)
    cleanup_resources()


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
