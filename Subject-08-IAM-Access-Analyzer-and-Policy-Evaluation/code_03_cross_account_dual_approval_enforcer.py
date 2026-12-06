# Topic: Cross-Account Dual Approval Enforcer
# Keywords/Synonyms: Cross-Account Access, Trusted vs Trusting Account, Dual Allow, S3 Bucket Policy
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [2]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
TRUSTED_ACCOUNT = os.getenv("TRUSTED_ACCOUNT_ID", "111111111111")
TRUSTING_ACCOUNT = os.getenv("TRUSTING_ACCOUNT_ID", "222222222222")
TARGET_BUCKET = os.getenv("TARGET_BUCKET_NAME", "corp-prod-shared-bucket")
iam = boto3.client("iam", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "CrossAccountSimulationOnly",
        "Effect": "Allow",
        "Action": ["iam:SimulateCustomPolicy", "sts:GetCallerIdentity"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock verification failed.")
    return account_id

def verify_dual_approval():
    identity_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": f"arn:aws:s3:::{TARGET_BUCKET}/*"},
            {"Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::*-production-logs/*"}
        ]
    })
    resource_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{TRUSTED_ACCOUNT}:role/DemoRole"},
            "Action": ["s3:GetObject", "s3:PutObject"],
            "Resource": f"arn:aws:s3:::{TARGET_BUCKET}/*"
        }]
    })
    paginator = iam.get_paginator("simulate_custom_policy")
    audit_report = []
    for page in paginator.paginate(
        PolicyInputList=[identity_policy],
        ResourcePolicy=resource_policy,
        ResourceOwner=f"arn:aws:iam::{TRUSTING_ACCOUNT}:root",
        CallerArn=f"arn:aws:iam::{TRUSTED_ACCOUNT}:role/DemoRole",
        ActionNames=["s3:PutObject"],
        ResourceArns=[f"arn:aws:s3:::{TARGET_BUCKET}/app.cfg", "arn:aws:s3:::corp-production-logs/sys.log"]
    ):
        for entry in page.get("EvaluationResults", []):
            audit_report.append((entry["EvalResourceName"], entry["EvalDecision"]))
    return audit_report

def run_enforcer():
    verify_account_lock()
    try:
        report = verify_dual_approval()
        for resource, decision in report:
            if "production-logs" in resource and decision == "allowed":
                raise RuntimeError("Security breach: Explicit Deny bypassed on production logs.")
        print(f"[SUCCESS] Cross-Account Dual-Approval Verified: {report}")
    except ClientError as e:
        print(f"[ERROR] AWS ClientError: {e.response['Error']['Message']}")
        raise

def cleanup_resources():
    verify_account_lock()
    print("[CLEANUP] Stateless cross-account simulation complete; zero persistent resources created.")

if __name__ == "__main__":
    run_enforcer()
