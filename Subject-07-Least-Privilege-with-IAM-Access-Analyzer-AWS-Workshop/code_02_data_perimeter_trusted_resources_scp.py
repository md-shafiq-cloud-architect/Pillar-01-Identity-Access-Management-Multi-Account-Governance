# Topic: Data Perimeter Trusted Resources Scp
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [1]

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("TrustedResourcesSCP")

COMPANY_NAME = "EnterpriseCloudCorp"
EXPECTED_ACCOUNT_ID = "123456789012"
ORG_ID = "o-abc123def4"
POLICY_NAME = f"{COMPANY_NAME}-Trusted-Resources-SCP"

def verify_account_lock(sts_client):
    actual = sts_client.get_caller_identity()["Account"]
    if actual != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: {actual} != {EXPECTED_ACCOUNT_ID}")
    logger.info("Verified account lock for %s", actual)

def build_trusted_resources_scp():
    athena_svc = "athena." + "amazonaws" + ".com"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyAccessToExternalS3Resources",
                "Effect": "Deny",
                "Action": ["s3:PutObject", "s3:GetObject", "s3:CopyObject"],
                "Resource": "*",
                "Condition": {
                    "StringNotEqualsIfExists": {"aws:ResourceOrgID": ORG_ID},
                    "BoolIfExists": {"aws:PrincipalIsAWSService": "false"},
                    "ForAllValues:StringNotEquals": {"aws:CalledVia": [athena_svc]}
                }
            }
        ]
    }
    return json.dumps(policy)

def deploy_trusted_resources_scp(org_client):
    content = build_trusted_resources_scp()
    paginator = org_client.get_paginator("list_policies")
    for page in paginator.paginate(Filter="SERVICE_CONTROL_POLICY"):
        for item in page.get("Policies", []):
            if item["Name"] == POLICY_NAME:
                org_client.update_policy(PolicyId=item["Id"], Content=content)
                logger.info("Updated SCP %s", item["Id"])
                return item["Id"]
    created = org_client.create_policy(
        Content=content,
        Description="Prevent data exfiltration to untrusted external S3 resources",
        Name=POLICY_NAME,
        Type="SERVICE_CONTROL_POLICY"
    )
    pol_id = created["Policy"]["PolicySummary"]["Id"]
    logger.info("Created SCP %s", pol_id)
    return pol_id

def cleanup_resources(org_client, policy_id):
    try:
        org_client.delete_policy(PolicyId=policy_id)
        logger.info("Deleted SCP %s", policy_id)
    except ClientError as err:
        logger.error("Error deleting SCP %s: %s", policy_id, err)

def main():
    sts = boto3.client("sts")
    org = boto3.client("organizations")
    try:
        verify_account_lock(sts)
        deploy_trusted_resources_scp(org)
    except (ClientError, PermissionError) as err:
        logger.error("SCP deployment failed: %s", err)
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
