# Topic: S3 Mandatory Project Tag Bucket Policy
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [6]

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("S3MandatoryProjectTag")

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
BUCKET_NAME = "enterprise-tagged-data-lake"

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: {acct}")
    logger.info("Verified account lock: %s", acct)

def build_mandatory_project_tag_policy():
    obj_arn = f"arn:aws:s3:::{BUCKET_NAME}/*"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyPutObjectWithoutProjectTagKey",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:PutObject",
                "Resource": obj_arn,
                "Condition": {
                    "ForAllValues:StringNotEquals": {"s3:RequestObjectTagKeys": ["Project"]}
                }
            }
        ]
    })

def apply_bucket_tag_guard(s3_client):
    s3_client.head_bucket(Bucket=BUCKET_NAME)
    policy_doc = build_mandatory_project_tag_policy()
    s3_client.put_bucket_policy(Bucket=BUCKET_NAME, Policy=policy_doc)
    logger.info("Enforced mandatory Project tag key on bucket: %s", BUCKET_NAME)
    return BUCKET_NAME

def cleanup_resources(s3_client):
    try:
        s3_client.delete_bucket_policy(Bucket=BUCKET_NAME)
        logger.info("Removed bucket policy from: %s", BUCKET_NAME)
    except ClientError as exc:
        logger.error("Failed removing bucket policy from %s: %s", BUCKET_NAME, exc)

def main():
    sts = boto3.client("sts")
    s3 = boto3.client("s3", region_name=REGION)
    try:
        verify_account_lock(sts)
        apply_bucket_tag_guard(s3)
    except (ClientError, PermissionError) as err:
        logger.error("Bucket tag policy error: %s", err)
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
