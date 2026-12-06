# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [11, 12]
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
POLICY_NAME = os.environ.get("GUARD_POLICY_NAME", "Subject03PayrollNotResourceGuard")
ALLOWED_PREFIX = os.environ.get("PAYROLL_BUCKET_ARN", "arn:aws:s3:::corp-hr-payroll-vault/*")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DenyAllBucketsExceptHrPayroll",
            "Effect": "Deny",
            "Action": "s3:*",
            "NotResource": [ALLOWED_PREFIX, "arn:aws:s3:::corp-hr-payroll-vault"]
        }
    ]
}

def verify_account_lock(sts_client):
    expected_acct = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
    actual_acct = sts_client.get_caller_identity()["Account"]
    if actual_acct != expected_acct:
        raise RuntimeError(f"Account lock mismatch: {actual_acct} != {expected_acct}")
    return actual_acct

def detect_notresource_escalation(policy_doc):
    findings = []
    stmts = policy_doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for idx, stmt in enumerate(stmts):
        if "NotResource" in stmt and stmt.get("Effect") == "Allow":
            actions = stmt.get("Action", [])
            act_list = actions if isinstance(actions, list) else [actions]
            if "*" in act_list or "iam:*" in act_list:
                findings.append(f"Stmt[{idx}] Allow + Action:* + NotResource lets attacker grant self-access via IAM")
            else:
                findings.append(f"Stmt[{idx}] Allow + NotResource risks unintended cross-service access; prefer Deny")
    return findings

def enforce_notresource_guard():
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    created_arns = []
    try:
        account_id = verify_account_lock(sts)
        assert not detect_notresource_escalation(LEAST_PRIVILEGE_POLICY)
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
                ver = iam.get_policy_version(
                    PolicyArn=pol["Arn"], VersionId=pol["DefaultVersionId"]
                )
                issues = detect_notresource_escalation(ver["PolicyVersion"]["Document"])
                if issues:
                    print(f"[VIOLATION] {pol['PolicyName']}: {issues}")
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
    artifacts = enforce_notresource_guard()
    cleanup_resources(iam_handle, artifacts)