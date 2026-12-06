# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [24]
import fnmatch
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
POLICY_NAME = os.environ.get("GUARD_POLICY_NAME", "Subject03CrossAccountTrustedGuard")
TRUSTING_BUCKET = os.environ.get("TRUSTING_BUCKET_ARN", "arn:aws:s3:::amzn-s3-demo-bucket-production/*")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowCrossAccountProdBucketOnly",
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetObject"],
            "Resource": TRUSTING_BUCKET
        },
        {
            "Sid": "DenyS3LogsCrossAccount",
            "Effect": "Deny",
            "Action": "s3:*",
            "Resource": "arn:aws:s3:::*log*/*"
        }
    ]
}

def verify_account_lock(sts_client):
    expected_acct = os.environ.get("EXPECTED_ACCOUNT_ID", "111111111111")
    actual_acct = sts_client.get_caller_identity()["Account"]
    if actual_acct != expected_acct:
        raise RuntimeError(f"Account lock mismatch: {actual_acct} != {expected_acct}")
    return actual_acct

def evaluate_cross_account_access(trusted_id_stmts, trusting_res_stmts, principal_arn, action, resource):
    for stmt in trusted_id_stmts + trusting_res_stmts:
        acts = stmt["Action"] if isinstance(stmt["Action"], list) else [stmt["Action"]]
        if stmt.get("Effect") == "Deny" and any(fnmatch.fnmatch(action, p) for p in acts) and fnmatch.fnmatch(resource, stmt["Resource"]):
            return False, "Explicit Deny in Trusted or Trusting Account"
    trusted_ok = any(
        s.get("Effect") == "Allow" and any(fnmatch.fnmatch(action, p) for p in (s["Action"] if isinstance(s["Action"], list) else [s["Action"]])) and fnmatch.fnmatch(resource, s["Resource"])
        for s in trusted_id_stmts
    )
    trusting_ok = any(
        s.get("Effect") == "Allow" and s.get("Principal", {}).get("AWS") == principal_arn and any(fnmatch.fnmatch(action, p) for p in (s["Action"] if isinstance(s["Action"], list) else [s["Action"]])) and fnmatch.fnmatch(resource, s["Resource"])
        for s in trusting_res_stmts
    )
    if trusted_ok and trusting_ok:
        return True, "Dual-Account Allow Confirmed"
    return False, "Missing Joint Allow (Both Accounts Must Approve)"

def enforce_cross_account_guard():
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    created_arns = []
    try:
        acct_id = verify_account_lock(sts)
        demo_role = f"arn:aws:iam::{acct_id}:role/Demo"
        trusting_pol = [{"Effect": "Allow", "Principal": {"AWS": demo_role}, "Action": "s3:PutObject", "Resource": TRUSTING_BUCKET}]
        assert evaluate_cross_account_access(LEAST_PRIVILEGE_POLICY["Statement"], trusting_pol, demo_role, "s3:PutObject", "arn:aws:s3:::amzn-s3-demo-bucket-production-logs/x.txt")[0] is False
        assert evaluate_cross_account_access(LEAST_PRIVILEGE_POLICY["Statement"], trusting_pol, demo_role, "s3:PutObject", "arn:aws:s3:::amzn-s3-demo-bucket-production/x.txt")[0] is True
        policy_arn = f"arn:aws:iam::{acct_id}:policy/{POLICY_NAME}"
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
    artifacts = enforce_cross_account_guard()
    cleanup_resources(iam_handle, artifacts)