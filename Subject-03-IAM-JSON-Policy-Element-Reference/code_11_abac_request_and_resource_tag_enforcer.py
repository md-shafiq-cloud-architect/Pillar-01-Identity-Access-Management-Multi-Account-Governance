# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [16, 18]
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
POLICY_NAME = os.environ.get("GUARD_POLICY_NAME", "Subject03AbacVolumeAndEcsGuard")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowCreateVolumeOnlyWithProjectTagAndNonProdResource",
            "Effect": "Allow",
            "Action": "ec2:CreateVolume",
            "Resource": "*",
            "Condition": {
                "Null": {"aws:RequestTag/project": "false"},
                "StringNotEquals": {"aws:ResourceTag/environment": "production"}
            }
        },
        {
            "Sid": "AllowEcsRunTaskInApprovedProdClustersOnly",
            "Effect": "Allow",
            "Action": "ecs:RunTask",
            "Resource": "*",
            "Condition": {
                "StringEquals": {
                    "aws:RequestTag/environment": ["production", "prod-backup"],
                    "ecs:cluster": ["default1", "default2"]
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

def validate_abac_tag_structure(policy_doc):
    raw_str = json.dumps(policy_doc)
    if "aws:RequestTag/project" not in raw_str or "aws:ResourceTag/environment" not in raw_str:
        raise ValueError("Missing mandatory ABAC RequestTag or ResourceTag enforcement")
    if "ecs:cluster" not in raw_str:
        raise ValueError("Missing ECS cluster single-valued context key restriction")

def enforce_abac_tag_guard():
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    created_arns = []
    try:
        account_id = verify_account_lock(sts)
        validate_abac_tag_structure(LEAST_PRIVILEGE_POLICY)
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
                    print(f"[ACTIVE] Verified ABAC Request/Resource Tag Guard: {pol['Arn']}")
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
    artifacts = enforce_abac_tag_guard()
    cleanup_resources(iam_handle, artifacts)