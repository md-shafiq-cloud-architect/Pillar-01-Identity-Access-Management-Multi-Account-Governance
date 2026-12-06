# Topic: Access Analyzer No Public Access Check
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [2]

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("NoPublicAccessGuard")

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized account: {acct}")
    logger.info("Account lock verified: %s", acct)

def build_candidate_bucket_policy():
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "InternalAccountOnlyAccess",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:root"},
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": "arn:aws:s3:::enterprise-secure-vault/*"
            }
        ]
    })

def verify_no_public_access(aa_client, policy_doc, resource_type="AWS::S3::Bucket"):
    response = aa_client.check_no_public_access(
        policyDocument=policy_doc,
        resourceType=resource_type
    )
    result = response.get("result")
    reasons = response.get("reasons", [])
    if result != "PASS":
        logger.error("Public access detected! Reasons: %s", reasons)
        raise PermissionError(f"Resource policy failed public access check: {reasons}")
    logger.info("check_no_public_access result: PASS (Zero public exposure)")
    return result

def cleanup_resources():
    logger.info("Stateless check_no_public_access complete; no persistent resources created")

def main():
    sts = boto3.client("sts")
    aa = boto3.client("accessanalyzer", region_name=REGION)
    try:
        verify_account_lock(sts)
        policy = build_candidate_bucket_policy()
        verify_no_public_access(aa, policy)
    except (ClientError, PermissionError) as err:
        logger.error("Public access guard halted: %s", err)
        raise
    finally:
        cleanup_resources()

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
