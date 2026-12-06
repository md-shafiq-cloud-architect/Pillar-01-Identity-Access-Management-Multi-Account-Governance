# Topic: Access Analyzer No New Access Diff
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [3]

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("NoNewAccessDiffGuard")

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: {acct}")
    logger.info("Account verified: %s", acct)

def get_policy_versions():
    existing = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "BaselineS3Read",
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": "arn:aws:s3:::enterprise-logs-prod/*"
            }
        ]
    })
    updated = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TightenedS3Read",
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": "arn:aws:s3:::enterprise-logs-prod/reports/*"
            }
        ]
    })
    return existing, updated

def check_for_privilege_escalation(aa_client, existing_doc, new_doc):
    resp = aa_client.check_no_new_access(
        existingPolicyDocument=existing_doc,
        newPolicyDocument=new_doc,
        policyType="IDENTITY_POLICY"
    )
    if resp.get("result") != "PASS":
        reasons = resp.get("reasons", [])
        logger.error("New privilege escalation detected: %s", reasons)
        raise PermissionError(f"Updated policy grants unauthorized new access: {reasons}")
    logger.info("check_no_new_access PASSED: Zero privilege escalation")
    return resp["result"]

def cleanup_resources():
    logger.info("Stateless policy diff check completed")

def main():
    sts = boto3.client("sts")
    aa = boto3.client("accessanalyzer", region_name=REGION)
    try:
        verify_account_lock(sts)
        old_pol, new_pol = get_policy_versions()
        check_for_privilege_escalation(aa, old_pol, new_pol)
    except (ClientError, PermissionError) as err:
        logger.error("Policy diff check failed: %s", err)
        raise
    finally:
        cleanup_resources()

if __name__ == "__main__":
    main()
