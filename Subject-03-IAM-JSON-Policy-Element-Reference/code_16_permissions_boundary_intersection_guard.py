# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [21, 22]
import fnmatch
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
BOUNDARY_NAME = os.environ.get("GUARD_BOUNDARY_NAME", "Subject03DevPermissionsBoundary")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowOnlyS3AndCloudWatchCeiling",
            "Effect": "Allow",
            "Action": ["s3:*", "cloudwatch:*"],
            "Resource": "*"
        },
        {
            "Sid": "ExplicitDenyIamEscalation",
            "Effect": "Deny",
            "Action": "iam:*",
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

def compute_effective_intersection(identity_stmts, boundary_stmts, action):
    for stmt in identity_stmts + boundary_stmts:
        acts = stmt["Action"] if isinstance(stmt["Action"], list) else [stmt["Action"]]
        if stmt.get("Effect") == "Deny" and any(fnmatch.fnmatch(action, p) for p in acts):
            return False
    id_allow = any(
        s.get("Effect") == "Allow" and any(fnmatch.fnmatch(action, p) for p in (s["Action"] if isinstance(s["Action"], list) else [s["Action"]]))
        for s in identity_stmts
    )
    bnd_allow = any(
        s.get("Effect") == "Allow" and any(fnmatch.fnmatch(action, p) for p in (s["Action"] if isinstance(s["Action"], list) else [s["Action"]]))
        for s in boundary_stmts
    )
    return id_allow and bnd_allow

def enforce_boundary_intersection_guard():
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    created_arns = []
    try:
        account_id = verify_account_lock(sts)
        identity_sample = [{"Effect": "Allow", "Action": ["s3:GetObject", "ec2:RunInstances", "iam:CreateUser"]}]
        bnd_stmts = LEAST_PRIVILEGE_POLICY["Statement"]
        assert compute_effective_intersection(identity_sample, bnd_stmts, "s3:GetObject") is True
        assert compute_effective_intersection(identity_sample, bnd_stmts, "ec2:RunInstances") is False
        assert compute_effective_intersection(identity_sample, bnd_stmts, "iam:CreateUser") is False
        boundary_arn = f"arn:aws:iam::{account_id}:policy/{BOUNDARY_NAME}"
        try:
            iam.get_policy(PolicyArn=boundary_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                resp = iam.create_policy(PolicyName=BOUNDARY_NAME, PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY))
                created_arns.append(resp["Policy"]["Arn"])
        paginator = iam.get_paginator("list_roles")
        for page in paginator.paginate():
            for role in page.get("Roles", []):
                if role["RoleName"].startswith("DevOps-") and "PermissionsBoundary" not in role:
                    print(f"[VIOLATION] Role {role['RoleName']} lacks mandatory Permissions Boundary")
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
    artifacts = enforce_boundary_intersection_guard()
    cleanup_resources(iam_handle, artifacts)