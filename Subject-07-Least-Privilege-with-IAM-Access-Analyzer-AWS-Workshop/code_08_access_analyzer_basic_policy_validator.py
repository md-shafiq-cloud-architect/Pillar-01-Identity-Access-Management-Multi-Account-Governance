# Topic: Access Analyzer Basic Policy Validator
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [2]

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("BasicPolicyValidator")

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account mismatch: {acct}")
    logger.info("Account lock verified: %s", acct)

def get_sample_policy_to_validate():
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ValidS3BucketPolicyWrite",
                "Effect": "Allow",
                "Action": ["s3:PutBucketPolicy"],
                "Resource": "arn:aws:s3:::enterprise-audit-bucket"
            }
        ]
    })

def validate_iam_policy_syntax(aa_client, policy_json, policy_type="IDENTITY_POLICY"):
    paginator = aa_client.get_paginator("validate_policy")
    findings = []
    for page in paginator.paginate(policyDocument=policy_json, policyType=policy_type):
        for item in page.get("findings", []):
            findings.append({
                "type": item["findingType"],
                "code": item["issueCode"],
                "details": item["findingDetails"]
            })
    blocking = [f for f in findings if f["type"] in ("ERROR", "SECURITY_WARNING")]
    if blocking:
        logger.error("Policy validation failed with %d blocking findings", len(blocking))
        raise ValueError(f"Blocking policy findings detected: {blocking}")
    logger.info("Policy validation passed cleanly (findings: %d)", len(findings))
    return findings

def cleanup_resources():
    logger.info("Stateless validation check completed; zero cloud state to tear down")

def main():
    sts = boto3.client("sts")
    aa = boto3.client("accessanalyzer", region_name=REGION)
    try:
        verify_account_lock(sts)
        policy_doc = get_sample_policy_to_validate()
        validate_iam_policy_syntax(aa, policy_doc)
    except (ClientError, PermissionError, ValueError) as err:
        logger.error("Validation error: %s", err)
        raise
    finally:
        cleanup_resources()

if __name__ == "__main__":
    main()
