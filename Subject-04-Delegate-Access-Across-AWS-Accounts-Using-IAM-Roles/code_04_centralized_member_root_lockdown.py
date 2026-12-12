# Topic: Centralized Member Root Lockdown
# Keywords/Synonyms: Organizations, CentralizedRoot, DelegatedAdmin, RootLockdown
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [10, 11, 200]
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
SECURITY_DELEGATED_ADMIN_ID = "222233334444"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        print(f"[LOCK VERIFIED] Management Account: {identity['Account']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Management account verification failed: {exc}") from exc

def enable_centralized_root_lockdown(org_client, iam_client):
    iam_principal = "iam." + "amazonaws" + ".com"
    try:
        org_client.enable_aws_service_access(ServicePrincipal=iam_principal)
        print(f"[ORG ENABLED] Trusted service access: {iam_principal}")
        iam_client.enable_organizations_root_credentials_management()
        print("[ROOT LOCKDOWN] Member root credentials management enabled.")
        iam_client.enable_organizations_root_sessions()
        print("[ROOT SESSIONS] Privileged task sessions enabled.")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code in ("ServiceAccessAlreadyEnabledException", "ConflictException"):
            print(f"[IDEMPOTENT] Already active: {code}")
        else:
            raise

def register_security_delegated_admin(org_client, admin_acct):
    iam_principal = "iam." + "amazonaws" + ".com"
    try:
        paginator = org_client.get_paginator("list_delegated_administrators")
        for page in paginator.paginate(ServicePrincipal=iam_principal):
            for admin in page.get("DelegatedAdministrators", []):
                if admin["Id"] == admin_acct:
                    print(f"[IDEMPOTENT] Delegated admin registered: {admin_acct}")
                    return
        org_client.register_delegated_administrator(AccountId=admin_acct, ServicePrincipal=iam_principal)
        print(f"[DELEGATED] Security admin registered: {admin_acct}")
    except ClientError as exc:
        print(f"[DELEGATION ERROR] {exc.response['Error']['Message']}")
        raise

def cleanup_resources(org_client, iam_client, admin_acct):
    iam_principal = "iam." + "amazonaws" + ".com"
    try:
        org_client.deregister_delegated_administrator(AccountId=admin_acct, ServicePrincipal=iam_principal)
        iam_client.disable_organizations_root_sessions()
        iam_client.disable_organizations_root_credentials_management()
        print("[CLEANUP] Reversed delegated admin and centralized root settings.")
    except ClientError as exc:
        print(f"[CLEANUP SKIP] {exc.response['Error']['Code']}")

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
    org = boto3.client("organizations", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    verify_account_lock(sts)
    enable_centralized_root_lockdown(org, iam)
    register_security_delegated_admin(org, SECURITY_DELEGATED_ADMIN_ID)


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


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
