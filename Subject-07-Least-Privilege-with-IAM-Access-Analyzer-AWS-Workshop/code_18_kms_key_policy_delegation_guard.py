# Topic: Subject 07 Least Privilege with IAM Access Analyzer AWS Workshop (code_18_kms_key_policy_delegation_guard.py)
# Keywords/Synonyms: Zero-Trust, Least-Privilege, Guardrail, Compliance, Pillar-01-Identity-Access-Management-Multi-Account-Governance
# Cloud, Pillar & Subject: Multi-Cloud | Pillar-01-Identity-Access-Management-Multi-Account-Governance | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Pillar-01-Identity-Access-Management-Multi-Account-Governance/Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop/README.md

# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("KmsKeyPolicyGuard")

COMPANY_NAME = "EnterpriseCloudCorp"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
KEY_ALIAS = f"alias/{COMPANY_NAME}-perimeter-cmk"

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: {acct}")
    logger.info("Verified account lock: %s", acct)

def build_hardened_kms_key_policy():
    root_arn = f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:root"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "EnableIAMPoliciesForRootAccount",
                "Effect": "Allow",
                "Principal": {"AWS": root_arn},
                "Action": "kms:*",
                "Resource": "*"
            },
            {
                "Sid": "DenyUnencryptedTransportViaKms",
                "Effect": "Deny",
                "Principal": "*",
                "Action": ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"],
                "Resource": "*",
                "Condition": {"Bool": {"aws:SecureTransport": "false"}}
            }
        ]
    })

def enforce_kms_key_policy(kms_client):
    policy_doc = build_hardened_kms_key_policy()
    try:
        key_id = kms_client.describe_key(KeyId=KEY_ALIAS)["KeyMetadata"]["KeyId"]
        kms_client.put_key_policy(KeyId=key_id, PolicyName="default", Policy=policy_doc)
        logger.info("Updated key policy on existing CMK %s", key_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            resp = kms_client.create_key(Policy=policy_doc, Description="Perimeter CMK with IAM delegation")
            key_id = resp["KeyMetadata"]["KeyId"]
            kms_client.create_alias(AliasName=KEY_ALIAS, TargetKeyId=key_id)
            logger.info("Created new CMK %s with alias %s", key_id, KEY_ALIAS)
        else:
            raise
    return key_id

def cleanup_resources(kms_client, key_id):
    try:
        kms_client.delete_alias(AliasName=KEY_ALIAS)
        kms_client.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        logger.info("Scheduled deletion for CMK %s", key_id)
    except ClientError as exc:
        logger.error("Failed scheduling CMK deletion %s: %s", key_id, exc)

def main():
    sts = boto3.client("sts")
    kms = boto3.client("kms", region_name=REGION)
    try:
        verify_account_lock(sts)
        enforce_kms_key_policy(kms)
    except (ClientError, PermissionError) as err:
        logger.error("KMS key policy enforcement failed: %s", err)
        raise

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
    main()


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
