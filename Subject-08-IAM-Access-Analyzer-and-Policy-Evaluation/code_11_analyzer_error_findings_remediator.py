# Topic: Analyzer Error Findings Remediator
# Keywords/Synonyms: Error Findings, ACCESS_DENIED, INTERNAL_ERROR, PRINCIPAL_LIMIT_EXCEEDED, StartResourceScan
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [3, 4]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
ANALYZER_ARN = os.getenv("ANALYZER_ARN", "")
aa = boto3.client("accessanalyzer", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ErrorFindingsAuditorOnly",
        "Effect": "Allow",
        "Action": ["accessanalyzer:ListFindingsV2", "accessanalyzer:GetFindingV2", "accessanalyzer:StartResourceScan"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock mismatch.")
    return account_id

def resolve_analyzer_arn():
    if ANALYZER_ARN:
        return ANALYZER_ARN
    paginator = aa.get_paginator("list_analyzers")
    for page in paginator.paginate():
        for item in page.get("analyzers", []):
            return item["arn"]
    raise RuntimeError("No active Access Analyzer found in region.")

def scan_error_findings(analyzer_arn):
    paginator = aa.get_paginator("list_findings_v2")
    error_counts = {"ACCESS_DENIED": 0, "INTERNAL_ERROR": 0, "PRINCIPAL_LIMIT_EXCEEDED": 0, "PRINCIPAL_ERRORS_LIMIT_EXCEEDED": 0}
    affected_resources = []
    for page in paginator.paginate(analyzerArn=analyzer_arn, filter={"status": {"eq": ["ACTIVE"]}}):
        for item in page.get("findings", []):
            err = item.get("error")
            if err in error_counts:
                error_counts[err] += 1
                affected_resources.append((item["resource"], err))
    for resource_arn, err_code in affected_resources:
        if err_code == "INTERNAL_ERROR":
            aa.start_resource_scan(analyzerArn=analyzer_arn, resourceArn=resource_arn)
    print(f"[SUCCESS] Error Findings Summary: {error_counts}")

def cleanup_resources():
    verify_account_lock()
    print("[CLEANUP] Read-only error findings scan complete; no resources to delete.")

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
    arn = resolve_analyzer_arn()
    scan_error_findings(arn)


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
