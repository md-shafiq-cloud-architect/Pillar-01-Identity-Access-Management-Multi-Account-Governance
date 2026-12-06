# Topic: Iam Role Trust External Id Guard
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [2]

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("RoleTrustExternalIdGuard")

COMPANY_NAME = "EnterpriseCloudCorp"
EXPECTED_ACCOUNT_ID = "123456789012"
TRUSTED_PARTNER_ACCOUNT = "987654321098"
EXTERNAL_ID = "ext-998877665544-perimeter"
ROLE_NAME = f"{COMPANY_NAME}-PartnerAuditRole"

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account mismatch: {acct}")
    logger.info("Verified account lock: %s", acct)

def build_hardened_trust_policy():
    partner_root = f"arn:aws:iam::{TRUSTED_PARTNER_ACCOUNT}:root"
    trust_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "RequireExternalIdAndSpecificPrincipal",
                "Effect": "Allow",
                "Principal": {"AWS": partner_root},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"sts:ExternalId": EXTERNAL_ID},
                    "Bool": {"aws:SecureTransport": "true"}
                }
            }
        ]
    }
    return json.dumps(trust_doc)

def create_or_update_hardened_role(iam_client):
    trust_policy = build_hardened_trust_policy()
    try:
        iam_client.get_role(RoleName=ROLE_NAME)
        iam_client.update_assume_role_policy(RoleName=ROLE_NAME, PolicyDocument=trust_policy)
        logger.info("Updated trust policy on role: %s", ROLE_NAME)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            iam_client.create_role(
                RoleName=ROLE_NAME,
                AssumeRolePolicyDocument=trust_policy,
                Description="Role protected against temporary credential theft"
            )
            waiter = iam_client.get_waiter("role_exists")
            waiter.wait(RoleName=ROLE_NAME)
            logger.info("Created hardened IAM role: %s", ROLE_NAME)
        else:
            raise
    return ROLE_NAME

def cleanup_resources(iam_client):
    try:
        iam_client.delete_role(RoleName=ROLE_NAME)
        logger.info("Deleted IAM role: %s", ROLE_NAME)
    except ClientError as exc:
        logger.error("Cleanup failed for role %s: %s", ROLE_NAME, exc)

def main():
    sts = boto3.client("sts")
    iam = boto3.client("iam")
    try:
        verify_account_lock(sts)
        create_or_update_hardened_role(iam)
    except (ClientError, PermissionError) as err:
        logger.error("Role trust guard failed: %s", err)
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
