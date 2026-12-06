# Topic: External Access Analyzer Findings Sync
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [3]

import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("AccessFindingsSync")

COMPANY_NAME = "EnterpriseCloudCorp"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
ANALYZER_NAME = f"{COMPANY_NAME}-account-external-analyzer"

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: {acct}")
    logger.info("Verified account lock: %s", acct)

def ensure_external_analyzer(aa_client):
    paginator = aa_client.get_paginator("list_analyzers")
    for page in paginator.paginate(type="ACCOUNT"):
        for item in page.get("analyzers", []):
            if item["name"] == ANALYZER_NAME:
                logger.info("Using existing analyzer: %s", item["arn"])
                return item["arn"]
    resp = aa_client.create_analyzer(analyzerName=ANALYZER_NAME, type="ACCOUNT")
    logger.info("Created external access analyzer: %s", resp["arn"])
    return resp["arn"]

def fetch_active_findings(aa_client, analyzer_arn, securityhub_client):
    paginator = aa_client.get_paginator("list_findings_v2")
    active_ids = []
    for page in paginator.paginate(analyzerArn=analyzer_arn, filter={"status": {"eq": ["ACTIVE"]}}):
        for finding in page.get("findings", []):
            active_ids.append(finding["id"])
    sh_filters = {"ProductName": [{"Value": "IAM Access Analyzer", "Comparison": "EQUALS"}]}
    sh_resp = securityhub_client.get_findings(Filters=sh_filters, MaxResults=20)
    logger.info("Active AA findings: %d | Security Hub CSPM findings: %d", len(active_ids), len(sh_resp.get("Findings", [])))
    return active_ids

def archive_resolved_or_approved_findings(aa_client, analyzer_arn, finding_ids):
    if not finding_ids:
        return
    aa_client.update_findings(analyzerArn=analyzer_arn, status="ARCHIVED", ids=finding_ids)
    logger.info("Archived %d findings on %s", len(finding_ids), analyzer_arn)

def cleanup_resources(aa_client):
    try:
        aa_client.delete_analyzer(analyzerName=ANALYZER_NAME)
        logger.info("Deleted analyzer: %s", ANALYZER_NAME)
    except ClientError as exc:
        logger.error("Failed deleting analyzer %s: %s", ANALYZER_NAME, exc)

def main():
    sts = boto3.client("sts")
    aa = boto3.client("accessanalyzer", region_name=REGION)
    sh = boto3.client("securityhub", region_name=REGION)
    try:
        verify_account_lock(sts)
        arn = ensure_external_analyzer(aa)
        fetch_active_findings(aa, arn, sh)
    except (ClientError, PermissionError) as err:
        logger.error("Access findings sync error: %s", err)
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
