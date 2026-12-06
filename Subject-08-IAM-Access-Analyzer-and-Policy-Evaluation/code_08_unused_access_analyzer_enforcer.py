# Topic: Unused Access Analyzer Enforcer
# Keywords/Synonyms: Unused Access Analyzer, UnusedIAMRole, UnusedIAMUserAccessKey, UnusedPermission, 90 Days
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [3, 5]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
ANALYZER_NAME = "CorpUnusedAccessAnalyzer"
UNUSED_DAYS = int(os.getenv("UNUSED_ACCESS_DAYS", "90"))
aa = boto3.client("accessanalyzer", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "UnusedAccessAnalyzerOps",
        "Effect": "Allow",
        "Action": ["accessanalyzer:CreateAnalyzer", "accessanalyzer:ListAnalyzers", "accessanalyzer:ListFindingsV2", "accessanalyzer:DeleteAnalyzer"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock mismatch.")
    return account_id

def deploy_unused_analyzer():
    paginator = aa.get_paginator("list_analyzers")
    for page in paginator.paginate(type="ACCOUNT_UNUSED_ACCESS"):
        for item in page.get("analyzers", []):
            if item["name"] == ANALYZER_NAME:
                return item["arn"]
    resp = aa.create_analyzer(
        analyzerName=ANALYZER_NAME,
        type="ACCOUNT_UNUSED_ACCESS",
        configuration={"unusedAccess": {"unusedAccessAge": UNUSED_DAYS}},
        clientToken=f"unused-analyzer-{REGION}-v1"
    )
    return resp["arn"]

def audit_unused_entities(analyzer_arn):
    paginator = aa.get_paginator("list_findings_v2")
    summary = {"UnusedIAMRole": 0, "UnusedIAMUserPassword": 0, "UnusedIAMUserAccessKey": 0, "UnusedPermission": 0}
    for page in paginator.paginate(analyzerArn=analyzer_arn, filter={"status": {"eq": ["ACTIVE"]}}):
        for finding in page.get("findings", []):
            f_type = finding.get("findingType", "")
            if f_type in summary:
                summary[f_type] += 1
    print(f"[SUCCESS] Unused Access Audit ({UNUSED_DAYS}d threshold): {summary}")

def cleanup_resources():
    verify_account_lock()
    try:
        aa.delete_analyzer(analyzerName=ANALYZER_NAME, clientToken=f"del-unused-{REGION}-v1")
        print(f"[CLEANUP] Deleted unused access analyzer {ANALYZER_NAME}")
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
    arn = deploy_unused_analyzer()
    audit_unused_entities(arn)
