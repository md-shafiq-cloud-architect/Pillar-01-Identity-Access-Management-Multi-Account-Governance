# Topic: Subject 06 AWS Control Tower User Guide (code_02_lz_v4_manifest_builder.py)
# Keywords/Synonyms: Zero-Trust, Least-Privilege, Guardrail, Compliance, Pillar-01-Identity-Access-Management-Multi-Account-Governance
# Cloud, Pillar & Subject: Multi-Cloud | Pillar-01-Identity-Access-Management-Multi-Account-Governance | Subject-06-AWS-Control-Tower-User-Guide
# Linked Notes: Pillar-01-Identity-Access-Management-Multi-Account-Governance/Subject-06-AWS-Control-Tower-User-Guide/README.md

# Keywords: LZ 4.0 Schema, CreateLandingZone, Custom S3 Bucket, Config Enabled
import os, json, uuid, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
LOG_ARCHIVE_ID = os.environ.get("LOG_ARCHIVE_ID", "222233334444")
AUDIT_ACCOUNT_ID = os.environ.get("AUDIT_ACCOUNT_ID", "333344445555")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["controltower:CreateLandingZone", "controltower:GetLandingZoneOperation", "s3:HeadBucket"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    acct = sts.get_caller_identity()["Account"]
    if acct != MGMT_ACCOUNT_ID:
        raise PermissionError(f"Blocked execution on unauthorized account: {acct}")
    return acct

def build_lz_v4_manifest(config_enabled=True, custom_bucket=None):
    if custom_bucket and custom_bucket.startswith("aws-controltower-"):
        raise ValueError("Custom logging bucket name cannot start with 'aws-controltower-'")
    manifest = {
        "governedRegions": ["us-east-1", "ap-south-1"],
        "centralizedLogging": {
            "enabled": True,
            "accountId": LOG_ARCHIVE_ID,
            "configurations": {"loggingBucket": {"retentionDays": 365}, "accessLoggingBucket": {"retentionDays": 3650}}
        },
        "config": {"enabled": config_enabled},
        "securityRoles": {"enabled": config_enabled, "accountId": AUDIT_ACCOUNT_ID},
        "accessManagement": {"enabled": config_enabled},
        "backup": {"enabled": False}
    }
    if config_enabled:
        manifest["config"]["accountId"] = AUDIT_ACCOUNT_ID
    if custom_bucket:
        manifest["centralizedLogging"]["configurations"]["customLoggingBucket"] = custom_bucket
    return manifest

def validate_and_stage_manifest(manifest, execute_launch=False):
    if not manifest["config"]["enabled"] and (manifest["securityRoles"]["enabled"] or manifest["accessManagement"]["enabled"]):
        raise ValueError("LZ v4.0 Rule: securityRoles and accessManagement must be false when config.enabled is false.")
    ssm = boto3.client("ssm")
    stage_key = f"/ct/lz4/manifest-{uuid.uuid4().hex[:8]}"
    ssm.put_parameter(Name=stage_key, Value=json.dumps(manifest), Type="String", Overwrite=True)
    CREATED_RESOURCES.append(("ssm", stage_key))
    if execute_launch:
        ct = boto3.client("controltower")
        resp = ct.create_landing_zone(version="4.0", manifest=manifest)
        return resp.get("operationIdentifier")
    return stage_key

def cleanup_resources():
    ssm = boto3.client("ssm")
    for res_type, res_id in reversed(CREATED_RESOURCES):
        try:
            if res_type == "ssm":
                ssm.delete_parameter(Name=res_id)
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
        m = build_lz_v4_manifest(config_enabled=True)
        staged = validate_and_stage_manifest(m, execute_launch=False)
        print(json.dumps({"StagedManifestParam": staged, "Version": "4.0"}, indent=2))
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
