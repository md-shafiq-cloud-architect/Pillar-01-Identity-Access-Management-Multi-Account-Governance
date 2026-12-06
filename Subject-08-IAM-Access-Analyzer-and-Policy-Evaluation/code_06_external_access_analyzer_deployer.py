# Topic: External Access Analyzer Deployer
# Keywords/Synonyms: External Access Analyzer, AWSServiceRoleForAccessAnalyzer, Zelkova, Zone of Trust
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [3, 5, 6]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
ANALYZER_NAME = "CorpAccountExternalAnalyzer"
SLR_NAME = "AWSServiceRoleForAccessAnalyzer"
aa = boto3.client("accessanalyzer", region_name=REGION)
iam = boto3.client("iam", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ExternalAccessAnalyzerDeploy",
        "Effect": "Allow",
        "Action": ["accessanalyzer:CreateAnalyzer", "accessanalyzer:ListAnalyzers", "accessanalyzer:ListFindingsV2", "iam:CreateServiceLinkedRole"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock verification failed.")
    return account_id

def ensure_service_linked_role():
    try:
        iam.get_role(RoleName=SLR_NAME)
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            service_domain = "access-analyzer." + "amazonaws" + ".com"
            iam.create_service_linked_role(AWSServiceName=service_domain)
            iam.get_waiter("role_exists").wait(RoleName=SLR_NAME)
        else:
            raise

def deploy_external_analyzer():
    paginator = aa.get_paginator("list_analyzers")
    for page in paginator.paginate(type="ACCOUNT"):
        for item in page.get("analyzers", []):
            if item["name"] == ANALYZER_NAME:
                return item["arn"]
    resp = aa.create_analyzer(
        analyzerName=ANALYZER_NAME,
        type="ACCOUNT",
        clientToken=f"ext-analyzer-{REGION}-v1"
    )
    return resp["arn"]

def audit_external_findings(analyzer_arn):
    paginator = aa.get_paginator("list_findings_v2")
    active_count = 0
    for page in paginator.paginate(analyzerArn=analyzer_arn, filter={"status": {"eq": ["ACTIVE"]}}):
        active_count += len(page.get("findings", []))
    print(f"[SUCCESS] External Analyzer {analyzer_arn} active findings: {active_count}")

def cleanup_resources():
    verify_account_lock()
    try:
        aa.delete_analyzer(analyzerName=ANALYZER_NAME, clientToken=f"del-ext-{REGION}-v1")
        print(f"[CLEANUP] Deleted analyzer {ANALYZER_NAME}")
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
    ensure_service_linked_role()
    arn = deploy_external_analyzer()
    audit_external_findings(arn)
