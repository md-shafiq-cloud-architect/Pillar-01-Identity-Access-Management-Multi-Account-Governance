# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [6, 25]
import fnmatch
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
POLICY_NAME = os.environ.get("GUARD_POLICY_NAME", "Subject03ExplicitImplicitDenyGuard")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowGetList",
            "Effect": "Allow",
            "Action": ["iam:Get*", "iam:List*"],
            "Resource": "*"
        },
        {
            "Sid": "DenyReports",
            "Effect": "Deny",
            "Action": "iam:*Report",
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    expected_acct = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
    actual_acct = sts_client.get_caller_identity()["Account"]
    if actual_acct != expected_acct:
        raise RuntimeError(f"Account lock mismatch: {actual_acct} != {expected_acct}")
    return actual_acct

def classify_action_outcome(policy_doc, action):
    stmts = policy_doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    explicit_deny = False
    explicit_allow = False
    for stmt in stmts:
        acts = stmt.get("Action", [])
        act_list = acts if isinstance(acts, list) else [acts]
        if any(fnmatch.fnmatch(action, pat) for pat in act_list):
            if stmt.get("Effect") == "Deny":
                explicit_deny = True
            elif stmt.get("Effect") == "Allow":
                explicit_allow = True
    if explicit_deny:
        return "EXPLICIT_DENY"
    if explicit_allow:
        return "EXPLICIT_ALLOW"
    return "IMPLICIT_DENY"

def enforce_deny_conflict_guard():
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    created_arns = []
    try:
        account_id = verify_account_lock(sts)
        assert classify_action_outcome(LEAST_PRIVILEGE_POLICY, "iam:ListUsers") == "EXPLICIT_ALLOW"
        assert classify_action_outcome(LEAST_PRIVILEGE_POLICY, "iam:CreatePolicy") == "IMPLICIT_DENY"
        assert classify_action_outcome(LEAST_PRIVILEGE_POLICY, "iam:GetOrganizationsAccessReport") == "EXPLICIT_DENY"
        policy_arn = f"arn:aws:iam::{account_id}:policy/{POLICY_NAME}"
        try:
            iam.get_policy(PolicyArn=policy_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                resp = iam.create_policy(PolicyName=POLICY_NAME, PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY))
                created_arns.append(resp["Policy"]["Arn"])
        paginator = iam.get_paginator("list_policies")
        for page in paginator.paginate(Scope="Local"):
            for pol in page.get("Policies", []):
                ver = iam.get_policy_version(PolicyArn=pol["Arn"], VersionId=pol["DefaultVersionId"])
                status = classify_action_outcome(ver["PolicyVersion"]["Document"], "iam:GetOrganizationsAccessReport")
                if status != "EXPLICIT_DENY":
                    print(f"[AUDIT_INFO] {pol['PolicyName']} report access status: {status}")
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
    artifacts = enforce_deny_conflict_guard()
    cleanup_resources(iam_handle, artifacts)