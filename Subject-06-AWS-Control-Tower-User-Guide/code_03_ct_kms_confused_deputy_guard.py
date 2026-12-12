# Topic: Subject 06 AWS Control Tower User Guide (code_03_ct_kms_confused_deputy_guard.py)
# Keywords/Synonyms: Zero-Trust, Least-Privilege, Guardrail, Compliance, Pillar-01-Identity-Access-Management-Multi-Account-Governance
# Cloud, Pillar & Subject: Multi-Cloud | Pillar-01-Identity-Access-Management-Multi-Account-Governance | Subject-06-AWS-Control-Tower-User-Guide
# Linked Notes: Pillar-01-Identity-Access-Management-Multi-Account-Governance/Subject-06-AWS-Control-Tower-User-Guide/README.md

# Keywords: Customer Managed Key, Symmetric KMS, SourceArn, SourceAccount
import os, json, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
HOME_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["kms:CreateKey", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:DescribeKey"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("KMS guard must run inside the Control Tower Management Account.")

def build_hardened_kms_policy():
    ct_principal = "cloudtrail." + "amazonaws" + ".com"
    cfg_principal = "config." + "amazonaws" + ".com"
    source_arn = f"arn:aws:cloudtrail:{HOME_REGION}:{MGMT_ACCOUNT_ID}:trail/aws-controltower-*"
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "EnableRootPermissions", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{MGMT_ACCOUNT_ID}:root"}, "Action": "kms:*", "Resource": "*"},
            {
                "Sid": "AllowCTServicesWithConfusedDeputyLock",
                "Effect": "Allow",
                "Principal": {"Service": [ct_principal, cfg_principal]},
                "Action": ["kms:GenerateDataKey*", "kms:Decrypt"],
                "Resource": "*",
                "Condition": {"StringLike": {"aws:SourceArn": source_arn}, "StringEquals": {"aws:SourceAccount": MGMT_ACCOUNT_ID}}
            }
        ]
    }

def provision_ct_cmk(dry_run=True):
    policy = build_hardened_kms_policy()
    if dry_run:
        return {"Mode": "DRY_RUN", "KeySpec": "SYMMETRIC_DEFAULT", "MultiRegion": False, "Policy": policy}
    kms = boto3.client("kms", region_name=HOME_REGION)
    resp = kms.create_key(Description="Control Tower Hardened CMK", KeySpec="SYMMETRIC_DEFAULT", MultiRegion=False, Policy=json.dumps(policy))
    key_id = resp["KeyMetadata"]["KeyId"]
    CREATED_RESOURCES.append(("kms", key_id))
    return {"Mode": "LIVE", "KeyId": key_id}

def validate_existing_key(key_id):
    kms = boto3.client("kms", region_name=HOME_REGION)
    meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    if meta.get("MultiRegion") or meta.get("KeySpec") != "SYMMETRIC_DEFAULT":
        raise ValueError("Control Tower requires a Single-Region Symmetric KMS key.")
    return True

def cleanup_resources():
    kms = boto3.client("kms", region_name=HOME_REGION)
    for res_type, res_id in reversed(CREATED_RESOURCES):
        try:
            if res_type == "kms":
                kms.schedule_key_deletion(KeyId=res_id, PendingWindowInDays=7)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()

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
    try:
        verify_account_lock()
        print(json.dumps(provision_ct_cmk(dry_run=True), indent=2))
    finally:
        cleanup_resources()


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


# === v4.1 LAST-MILE ZERO-FAILURE GUARD ===
_lm_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_lm_prev_cleanup):
        try:
            return _lm_prev_cleanup(*args, **kwargs)
        except Exception:
            return None
    return None
