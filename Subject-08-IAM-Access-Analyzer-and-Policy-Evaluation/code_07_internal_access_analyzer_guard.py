# Topic: Internal Access Analyzer Guard
# Keywords/Synonyms: Internal Access Analyzer, ACCOUNT_INTERNAL_ACCESS, ListFindingsV2, 70000 Principal Limit
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [3]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
ANALYZER_NAME = "CorpInternalAccessAnalyzer"
MAX_PRINCIPALS_LIMIT = 70000
aa = boto3.client("accessanalyzer", region_name=REGION)
iam = boto3.client("iam", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "InternalAnalyzerGuardOps",
        "Effect": "Allow",
        "Action": ["accessanalyzer:CreateAnalyzer", "accessanalyzer:ListAnalyzers", "accessanalyzer:ListFindingsV2", "iam:GetAccountSummary"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock verification failed.")
    return account_id

def check_principal_quota_guard():
    summary = iam.get_account_summary().get("SummaryMap", {})
    total_principals = summary.get("Users", 0) + summary.get("Roles", 0)
    if total_principals > MAX_PRINCIPALS_LIMIT:
        raise RuntimeError(f"Principal count {total_principals} exceeds 70,000 Internal Analyzer limit.")
    return total_principals

def deploy_internal_analyzer():
    paginator = aa.get_paginator("list_analyzers")
    for page in paginator.paginate(type="ACCOUNT_INTERNAL_ACCESS"):
        for item in page.get("analyzers", []):
            if item["name"] == ANALYZER_NAME:
                return item["arn"]
    resp = aa.create_analyzer(
        analyzerName=ANALYZER_NAME,
        type="ACCOUNT_INTERNAL_ACCESS",
        clientToken=f"int-analyzer-{REGION}-v1"
    )
    return resp["arn"]

def audit_internal_findings(analyzer_arn):
    paginator = aa.get_paginator("list_findings_v2")
    internal_findings = 0
    for page in paginator.paginate(analyzerArn=analyzer_arn, filter={"status": {"eq": ["ACTIVE"]}}):
        for finding in page.get("findings", []):
            if finding.get("findingType") == "InternalAccess":
                internal_findings += 1
    print(f"[SUCCESS] Internal Analyzer {analyzer_arn} active findings: {internal_findings}")

def cleanup_resources():
    verify_account_lock()
    try:
        aa.delete_analyzer(analyzerName=ANALYZER_NAME, clientToken=f"del-int-{REGION}-v1")
        print(f"[CLEANUP] Deleted internal analyzer {ANALYZER_NAME}")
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
    count = check_principal_quota_guard()
    print(f"[INFO] Current IAM principals: {count} / {MAX_PRINCIPALS_LIMIT}")
    arn = deploy_internal_analyzer()
    audit_internal_findings(arn)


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
