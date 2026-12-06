# Topic: External Resource Sharing Block Scp
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [2]

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ExternalSharingBlockSCP")

COMPANY_NAME = "EnterpriseCloudCorp"
EXPECTED_ACCOUNT_ID = "123456789012"
ORG_ID = "o-abc123def4"
POLICY_NAME = f"{COMPANY_NAME}-Block-External-Sharing-SCP"

def verify_account_lock(sts_client):
    actual = sts_client.get_caller_identity()["Account"]
    if actual != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: expected {EXPECTED_ACCOUNT_ID}, got {actual}")
    logger.info("Verified account lock: %s", actual)

def build_sharing_block_scp():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyExternalSnapshotAmiAndRamSharing",
                "Effect": "Deny",
                "Action": [
                    "ec2:ModifyImageAttribute",
                    "ec2:ModifySnapshotAttribute",
                    "rds:ModifyDBSnapshotAttribute",
                    "ram:CreateResourceShare",
                    "ram:AssociateResourceShare",
                    "events:PutTargets",
                    "logs:PutSubscriptionFilter"
                ],
                "Resource": "*",
                "Condition": {
                    "StringNotEqualsIfExists": {"aws:PrincipalOrgID": ORG_ID},
                    "StringNotEquals": {"aws:PrincipalTag/SecurityException": "Approved"}
                }
            }
        ]
    }
    return json.dumps(policy)

def enforce_external_sharing_scp(org_client):
    content = build_sharing_block_scp()
    paginator = org_client.get_paginator("list_policies")
    for page in paginator.paginate(Filter="SERVICE_CONTROL_POLICY"):
        for item in page.get("Policies", []):
            if item["Name"] == POLICY_NAME:
                org_client.update_policy(PolicyId=item["Id"], Content=content)
                logger.info("Updated sharing block SCP: %s", item["Id"])
                return item["Id"]
    resp = org_client.create_policy(
        Content=content,
        Description="Block external AMI, Snapshot, RAM, and EventBridge sharing",
        Name=POLICY_NAME,
        Type="SERVICE_CONTROL_POLICY"
    )
    pol_id = resp["Policy"]["PolicySummary"]["Id"]
    logger.info("Created sharing block SCP: %s", pol_id)
    return pol_id

def cleanup_resources(org_client, policy_id):
    try:
        org_client.delete_policy(PolicyId=policy_id)
        logger.info("Cleaned up SCP: %s", policy_id)
    except ClientError as exc:
        logger.error("Cleanup failed for SCP %s: %s", policy_id, exc)

def main():
    sts = boto3.client("sts")
    org = boto3.client("organizations")
    try:
        verify_account_lock(sts)
        enforce_external_sharing_scp(org)
    except (ClientError, PermissionError) as err:
        logger.error("External sharing SCP failed: %s", err)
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
