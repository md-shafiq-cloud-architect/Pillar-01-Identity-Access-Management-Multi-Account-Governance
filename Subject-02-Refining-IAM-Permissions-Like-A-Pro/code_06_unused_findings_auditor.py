# Topic: Unused Findings Auditor
# Keywords/Synonyms: ListFindingsV2, GetFindingV2, Stale Credentials, Dormant Role Inventory
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-02-Refining-IAM-Permissions-Like-A-Pro
# Linked Notes: Subject-02 -> Notes [5, 10]

import os
import json
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

BOTO_CFG = Config(retries={"max_attempts": 5, "mode": "adaptive"}, connect_timeout=5, read_timeout=15)
REGION = os.environ.get("AWS_REGION", "us-east-1")
EXPECTED_ACCOUNT = os.environ.get("EXPECTED_AWS_ACCOUNT_ID", "")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "UnusedFindingsAuditRead",
            "Effect": "Allow",
            "Action": [
                "access-analyzer:ListAnalyzers",
                "access-analyzer:ListFindingsV2",
                "access-analyzer:GetFindingV2",
                "sts:GetCallerIdentity"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity()["Account"]
    if EXPECTED_ACCOUNT and account_id != EXPECTED_ACCOUNT:
        raise RuntimeError(f"Account mismatch: {account_id}")
    return account_id

def get_active_unused_analyzer_arn(aa_client):
    paginator = aa_client.get_paginator("list_analyzers")
    for page in paginator.paginate(type="ACCOUNT_UNUSED_ACCESS"):
        for analyzer in page.get("analyzers", []):
            if analyzer["status"] == "ACTIVE":
                return analyzer["arn"]
    return None

def collect_unused_findings(aa_client, analyzer_arn):
    paginator = aa_client.get_paginator("list_findings_v2")
    results = []
    for page in paginator.paginate(analyzerArn=analyzer_arn, filter={"status": {"eq": ["ACTIVE"]}}):
        for item in page.get("findings", []):
            detail = aa_client.get_finding_v2(analyzerArn=analyzer_arn, id=item["id"])
            results.append({
                "id": item["id"],
                "type": item["findingType"],
                "resource": item["resource"],
                "detailCount": len(detail.get("findingDetails", []))
            })
    return results

def cleanup_resources():
    return {"stateless": True, "cleaned": 0, "note": "Read-only findings audit"}

def run_unused_audit():
    sts = boto3.client("sts", region_name=REGION, config=BOTO_CFG)
    aa = boto3.client("accessanalyzer", region_name=REGION, config=BOTO_CFG)
    account_id = verify_account_lock(sts)
    arn = get_active_unused_analyzer_arn(aa)
    if not arn:
        return {"account": account_id, "status": "NO_ACTIVE_UNUSED_ANALYZER", "findings": []}
    findings = collect_unused_findings(aa, arn)
    return {"account": account_id, "analyzerArn": arn, "activeUnusedCount": len(findings), "findings": findings}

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
    print(json.dumps(run_unused_audit(), indent=2))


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
