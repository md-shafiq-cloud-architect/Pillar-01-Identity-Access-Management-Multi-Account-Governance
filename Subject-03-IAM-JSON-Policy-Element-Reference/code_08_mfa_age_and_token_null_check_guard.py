# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [13, 14]
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
POLICY_NAME = os.environ.get("GUARD_POLICY_NAME", "Subject03MfaAgeAndTokenGuard")
MAX_MFA_AGE_SECONDS = int(os.environ.get("MAX_MFA_AGE_SECONDS", "3600"))

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceFreshMfaAndTemporaryTokenOnly",
            "Effect": "Deny",
            "Action": ["iam:DeactivateMFADevice", "iam:DeleteVirtualMFADevice", "iam:CreateAccessKey"],
            "Resource": "*",
            "Condition": {
                "NumericGreaterThan": {"aws:MultiFactorAuthAge": str(MAX_MFA_AGE_SECONDS)}
            }
        },
        {
            "Sid": "BlockLongTermStaticAccessKeys",
            "Effect": "Deny",
            "Action": ["iam:DeactivateMFADevice", "iam:DeleteVirtualMFADevice"],
            "Resource": "*",
            "Condition": {
                "Null": {"aws:TokenIssueTime": "true"}
            }
        }
    ]
}

def verify_account_lock(sts_client):
    expected_acct = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
    actual_acct = sts_client.get_caller_identity()["Account"]
    if actual_acct != expected_acct:
        raise RuntimeError(f"Account lock mismatch: {actual_acct} != {expected_acct}")
    return actual_acct

def validate_mfa_and_token_conditions(policy_doc):
    raw_json = json.dumps(policy_doc)
    if "aws:MultiFactorAuthAge" not in raw_json:
        raise ValueError("Missing aws:MultiFactorAuthAge recency check")
    if "aws:TokenIssueTime" not in raw_json or '"Null"' not in raw_json:
        raise ValueError("Missing Null check on aws:TokenIssueTime to block static IAM keys")

def enforce_mfa_token_guard():
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    created_arns = []
    try:
        account_id = verify_account_lock(sts)
        validate_mfa_and_token_conditions(LEAST_PRIVILEGE_POLICY)
        policy_arn = f"arn:aws:iam::{account_id}:policy/{POLICY_NAME}"
        try:
            iam.get_policy(PolicyArn=policy_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                resp = iam.create_policy(
                    PolicyName=POLICY_NAME,
                    PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY)
                )
                created_arns.append(resp["Policy"]["Arn"])
        paginator = iam.get_paginator("list_policies")
        for page in paginator.paginate(Scope="Local"):
            for pol in page.get("Policies", []):
                if pol["PolicyName"] == POLICY_NAME:
                    print(f"[ACTIVE] Verified MFA Age & Token Null Guard: {pol['Arn']}")
        return created_arns
    except ClientError as err:
        print(f"[AWS_ERROR] {err.response['Error']['Code']}: {err.response['Error']['Message']}")
        raise

def cleanup_resources(iam_client, created_arns):
    for arn in reversed(created_arns):
        try:
            iam_client.delete_policy(PolicyArn=arn)
            print(f"[CLEANUP] Deleted {arn}")
        except ClientError as err:
            print(f"[CLEANUP_WARN] {arn}: {err.response['Error']['Code']}")

if __name__ == "__main__":
    iam_handle = boto3.client("iam", region_name=REGION)
    artifacts = enforce_mfa_token_guard()
    cleanup_resources(iam_handle, artifacts)