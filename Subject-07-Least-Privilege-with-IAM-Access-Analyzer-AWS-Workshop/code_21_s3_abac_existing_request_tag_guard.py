# Topic: S3 Abac Existing Request Tag Guard
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [6]

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("S3AbacTagIsolation")

COMPANY_NAME = "EnterpriseCloudCorp"
EXPECTED_ACCOUNT_ID = "123456789012"
BUCKET_NAME = "enterprise-tagged-data-lake"
POLICY_NAME = f"{COMPANY_NAME}-S3-ABAC-Project-Isolation"

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock mismatch: {acct}")
    logger.info("Account lock verified: %s", acct)

def build_abac_project_isolation_policy():
    obj_arn = f"arn:aws:s3:::{BUCKET_NAME}/*"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowPutOnlyWithMatchingPrincipalProjectTag",
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:PutObjectTagging"],
                "Resource": obj_arn,
                "Condition": {"StringEquals": {"s3:RequestObjectTag/Project": "${aws:PrincipalTag/Project}"}}
            },
            {
                "Sid": "AllowReadDeleteOnlyForOwnProjectObjects",
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:DeleteObject"],
                "Resource": obj_arn,
                "Condition": {"StringEquals": {"s3:ExistingObjectTag/Project": "${aws:PrincipalTag/Project}"}}
            }
        ]
    })

def deploy_abac_policy(iam_client):
    policy_arn = f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:policy/{POLICY_NAME}"
    doc = build_abac_project_isolation_policy()
    try:
        iam_client.get_policy(PolicyArn=policy_arn)
        iam_client.create_policy_version(PolicyArn=policy_arn, PolicyDocument=doc, SetAsDefault=True)
        logger.info("Updated ABAC policy: %s", policy_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            iam_client.create_policy(PolicyName=POLICY_NAME, PolicyDocument=doc)
            logger.info("Created ABAC policy: %s", policy_arn)
        else:
            raise
    return policy_arn

def cleanup_resources(iam_client, policy_arn):
    try:
        iam_client.delete_policy(PolicyArn=policy_arn)
        logger.info("Deleted ABAC policy: %s", policy_arn)
    except ClientError as exc:
        logger.error("Cleanup error for %s: %s", policy_arn, exc)

def main():
    sts = boto3.client("sts")
    iam = boto3.client("iam")
    try:
        verify_account_lock(sts)
        deploy_abac_policy(iam)
    except (ClientError, PermissionError) as err:
        logger.error("ABAC policy deployment failed: %s", err)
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
