# Topic: Iam Permissions Boundary Guard
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [4, 5]

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("PermissionsBoundaryGuard")

COMPANY_NAME = "EnterpriseCloudCorp"
EXPECTED_ACCOUNT_ID = "123456789012"
BOUNDARY_NAME = f"{COMPANY_NAME}-Developer-Permissions-Boundary"
TARGET_ROLE_NAME = f"{COMPANY_NAME}-AppDeveloperRole"

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account mismatch: {acct}")
    logger.info("Account lock verified: %s", acct)

def build_boundary_policy_doc():
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowApprovedAppServices",
                "Effect": "Allow",
                "Action": ["s3:*", "dynamodb:*", "logs:*"],
                "Resource": "*"
            },
            {
                "Sid": "ExplicitDenyIamAndOrgEscalation",
                "Effect": "Deny",
                "Action": ["iam:*", "organizations:*", "s3:DeleteBucket"],
                "Resource": "*"
            }
        ]
    })

def attach_permissions_boundary(iam_client):
    boundary_arn = f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:policy/{BOUNDARY_NAME}"
    doc = build_boundary_policy_doc()
    try:
        iam_client.get_policy(PolicyArn=boundary_arn)
        iam_client.create_policy_version(PolicyArn=boundary_arn, PolicyDocument=doc, SetAsDefault=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            iam_client.create_policy(PolicyName=BOUNDARY_NAME, PolicyDocument=doc)
        else:
            raise
    iam_client.put_role_permissions_boundary(RoleName=TARGET_ROLE_NAME, PermissionsBoundary=boundary_arn)
    logger.info("Attached permissions boundary %s to role %s", boundary_arn, TARGET_ROLE_NAME)
    return boundary_arn

def cleanup_resources(iam_client, boundary_arn):
    try:
        iam_client.delete_role_permissions_boundary(RoleName=TARGET_ROLE_NAME)
        iam_client.delete_policy(PolicyArn=boundary_arn)
        logger.info("Removed permissions boundary from %s and deleted policy", TARGET_ROLE_NAME)
    except ClientError as exc:
        logger.error("Boundary cleanup error: %s", exc)

def main():
    sts = boto3.client("sts")
    iam = boto3.client("iam")
    try:
        verify_account_lock(sts)
        attach_permissions_boundary(iam)
    except (ClientError, PermissionError) as err:
        logger.error("Permissions boundary enforcement failed: %s", err)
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
