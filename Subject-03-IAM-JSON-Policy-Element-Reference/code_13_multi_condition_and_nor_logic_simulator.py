# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [15]
import fnmatch
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
POLICY_NAME = os.environ.get("GUARD_POLICY_NAME", "Subject03MultiConditionAndNorGuard")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DeptRoleAndNorPrincipalGuard",
            "Effect": "Allow",
            "Action": "s3:ListBucket",
            "Resource": "arn:aws:s3:::corp-audit-ledger",
            "Condition": {
                "StringEquals": {
                    "aws:PrincipalTag/department": ["finance", "hr", "legal"],
                    "aws:PrincipalTag/role": ["audit", "security"]
                },
                "ArnNotLike": {
                    "aws:PrincipalArn": ["arn:aws:iam::*:user/Ana", "arn:aws:iam::*:user/Mary"]
                }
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

def evaluate_condition_block(condition_block, request_ctx):
    for operator, key_map in condition_block.items():
        is_negated = "Not" in operator
        for ctx_key, expected_vals in key_map.items():
            vals = expected_vals if isinstance(expected_vals, list) else [expected_vals]
            actual = request_ctx.get(ctx_key)
            if actual is None:
                return False
            matched = any(fnmatch.fnmatch(str(actual), str(pat)) for pat in vals)
            if (is_negated and matched) or (not is_negated and not matched):
                return False
    return True

def enforce_multi_condition_guard():
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    created_arns = []
    try:
        account_id = verify_account_lock(sts)
        cond = LEAST_PRIVILEGE_POLICY["Statement"][0]["Condition"]
        nikki_ctx = {"aws:PrincipalTag/department": "legal", "aws:PrincipalTag/role": "audit", "aws:PrincipalArn": f"arn:aws:iam::{account_id}:user/Nikki"}
        mary_ctx = {"aws:PrincipalTag/department": "hr", "aws:PrincipalTag/role": "audit", "aws:PrincipalArn": f"arn:aws:iam::{account_id}:user/Mary"}
        assert evaluate_condition_block(cond, nikki_ctx) is True
        assert evaluate_condition_block(cond, mary_ctx) is False
        policy_arn = f"arn:aws:iam::{account_id}:policy/{POLICY_NAME}"
        try:
            iam.get_policy(PolicyArn=policy_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                resp = iam.create_policy(PolicyName=POLICY_NAME, PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY))
                created_arns.append(resp["Policy"]["Arn"])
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
    artifacts = enforce_multi_condition_guard()
    cleanup_resources(iam_handle, artifacts)