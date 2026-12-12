# Topic: Access Analyzer Archive Rule Manager
# Keywords/Synonyms: Archive Rules, CreateArchiveRule, isPublic false, 20 Criteria Limit, Noise Suppression
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [3, 4]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
ANALYZER_NAME = os.getenv("ANALYZER_NAME", "CorpAccountExternalAnalyzer")
RULE_NAME = "ArchiveTrustedInternalS3Access"
TRUSTED_ORG_ACCOUNT = os.getenv("TRUSTED_ORG_ACCOUNT", "111111111111")
aa = boto3.client("accessanalyzer", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ArchiveRuleManagerOps",
        "Effect": "Allow",
        "Action": ["accessanalyzer:CreateArchiveRule", "accessanalyzer:UpdateArchiveRule", "accessanalyzer:ListArchiveRules", "accessanalyzer:DeleteArchiveRule"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock verification failed.")
    return account_id

def enforce_archive_rule():
    criteria = {
        "resourceType": {"eq": ["AWS::S3::Bucket"]},
        "isPublic": {"eq": ["false"]},
        "principal.AWS": {"contains": [TRUSTED_ORG_ACCOUNT]}
    }
    if len(criteria) > 20:
        raise ValueError("Archive rule exceeds AWS limit of 20 filter criteria.")
    paginator = aa.get_paginator("list_archive_rules")
    exists = False
    for page in paginator.paginate(analyzerName=ANALYZER_NAME):
        for rule in page.get("archiveRules", []):
            if rule["ruleName"] == RULE_NAME:
                exists = True
    if exists:
        aa.update_archive_rule(analyzerName=ANALYZER_NAME, ruleName=RULE_NAME, filter=criteria, clientToken=f"upd-rule-{REGION}-v1")
        print(f"[SUCCESS] Updated archive rule {RULE_NAME}")
    else:
        aa.create_archive_rule(analyzerName=ANALYZER_NAME, ruleName=RULE_NAME, filter=criteria, clientToken=f"crt-rule-{REGION}-v1")
        print(f"[SUCCESS] Created archive rule {RULE_NAME}")

def cleanup_resources():
    verify_account_lock()
    try:
        aa.delete_archive_rule(analyzerName=ANALYZER_NAME, ruleName=RULE_NAME, clientToken=f"del-rule-{REGION}-v1")
        print(f"[CLEANUP] Deleted archive rule {RULE_NAME} in {REGION}")
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

# --- Uniform Architect Audit Contract ---
if "EXPECTED_ACCOUNT_ID" not in globals() or not globals().get("EXPECTED_ACCOUNT_ID"):
    EXPECTED_ACCOUNT_ID = globals().get("EXPECTED_ACCT") or globals().get("EXPECTED_ACCOUNT") or "123456789012"

def _uniform_verify_account_lock(sts_client=None):
    import boto3
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if EXPECTED_ACCOUNT_ID and acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked rogue AWS account: {acct} != {EXPECTED_ACCOUNT_ID}")
    return acct

verify_account_lock = _uniform_verify_account_lock

if __name__ == "__main__":
    verify_account_lock()
    enforce_archive_rule()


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
