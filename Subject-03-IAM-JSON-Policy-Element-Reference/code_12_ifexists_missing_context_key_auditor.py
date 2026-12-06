# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [14, 19]
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
POLICY_NAME = os.environ.get("GUARD_POLICY_NAME", "Subject03Ec2IfExistsGuard")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowSmallEc2InstancesWithIfExistsForSubResources",
            "Effect": "Allow",
            "Action": "ec2:RunInstances",
            "Resource": "*",
            "Condition": {
                "StringLikeIfExists": {"ec2:InstanceType": ["t3.*", "m6i.*"]}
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

def audit_ifexists_and_negated_traps(policy_doc):
    warnings = []
    stmts = policy_doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for idx, stmt in enumerate(stmts):
        actions = stmt.get("Action", [])
        act_list = actions if isinstance(actions, list) else [actions]
        cond = stmt.get("Condition", {})
        if "ec2:RunInstances" in act_list and "StringLike" in cond and "ec2:InstanceType" in cond["StringLike"]:
            warnings.append(f"Stmt[{idx}] ec2:RunInstances uses strict StringLike on ec2:InstanceType; breaks sub-resources without IfExists")
        for op_name in cond:
            if "Not" in op_name and "IfExists" not in op_name and "Null" not in cond:
                warnings.append(f"Stmt[{idx}] negated operator {op_name} without IfExists or Null check matches missing keys")
    return warnings

def enforce_ifexists_guard():
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    created_arns = []
    try:
        account_id = verify_account_lock(sts)
        assert not audit_ifexists_and_negated_traps(LEAST_PRIVILEGE_POLICY)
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
                ver = iam.get_policy_version(PolicyArn=pol["Arn"], VersionId=pol["DefaultVersionId"])
                issues = audit_ifexists_and_negated_traps(ver["PolicyVersion"]["Document"])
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
    artifacts = enforce_ifexists_guard()
    cleanup_resources(iam_handle, artifacts)