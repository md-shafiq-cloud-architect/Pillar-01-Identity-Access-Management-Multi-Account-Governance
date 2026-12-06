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
