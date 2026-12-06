# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [7, 8]
import json
import os
import uuid
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
BUCKET_NAME = os.environ.get("GUARD_BUCKET_NAME", "subject03-principal-guard-vault")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AuditS3BucketResourcePolicies",
            "Effect": "Allow",
            "Action": ["s3:ListAllMyBuckets", "s3:GetBucketPolicy", "s3:PutBucketPolicy"],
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

def audit_principal_security(policy_doc):
    findings = []
    stmts = policy_doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for idx, stmt in enumerate(stmts):
        if "NotPrincipal" in stmt:
            findings.append(f"Stmt[{idx}] uses deprecated/unsafe NotPrincipal; use Deny + Principal:* + ArnNotEquals")
        principal = stmt.get("Principal")
        is_wildcard = principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*")
        if stmt.get("Effect") == "Allow" and is_wildcard:
            cond = stmt.get("Condition", {})
            if "aws:PrincipalArn" not in json.dumps(cond):
                findings.append(f"Stmt[{idx}] allows Principal:* without aws:PrincipalArn restriction")
    return findings

def enforce_principal_guard():
    sts = boto3.client("sts", region_name=REGION)
    s3 = boto3.client("s3", region_name=REGION)
    created_buckets = []
    try:
        account_id = verify_account_lock(sts)
        bucket = f"{BUCKET_NAME}-{account_id}"
        s3.create_bucket(Bucket=bucket)
        s3.get_waiter("bucket_exists").wait(Bucket=bucket)
        created_buckets.append(bucket)
        safe_policy = {
            "Version": "2012-10-17",
            "Id": str(uuid.uuid4()),
            "Statement": [
                {
                    "Sid": "DenyAllExceptTrustedAccountArn",
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                    "Condition": {
                        "ArnNotEquals": {"aws:PrincipalArn": f"arn:aws:iam::{account_id}:root"}
                    }
                }
            ]
        }
        assert not audit_principal_security(safe_policy)
        s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(safe_policy))
        for bkt in s3.list_buckets().get("Buckets", []):
            if bkt["Name"].startswith("subject03-"):
                pol = json.loads(s3.get_bucket_policy(Bucket=bkt["Name"])["Policy"])
                issues = audit_principal_security(pol)
                if issues:
                    print(f"[VIOLATION] {bkt['Name']}: {issues}")
        return created_buckets
    except ClientError as err:
        print(f"[AWS_ERROR] {err.response['Error']['Code']}: {err.response['Error']['Message']}")
        raise

def cleanup_resources(s3_client, buckets):
    for bkt in reversed(buckets):
        try:
            s3_client.delete_bucket_policy(Bucket=bkt)
            s3_client.delete_bucket(Bucket=bkt)
            print(f"[CLEANUP] Deleted {bkt}")
        except ClientError as err:
            print(f"[CLEANUP_WARN] {bkt}: {err.response['Error']['Code']}")

if __name__ == "__main__":
    s3_handle = boto3.client("s3", region_name=REGION)
    artifacts = enforce_principal_guard()
    cleanup_resources(s3_handle, artifacts)