# Topic: IAM Policy Best Practice Validator
# Keywords/Synonyms: ValidatePolicy, SECURITY_WARNING, ERROR, WARNING, SUGGESTION, Policy Linting
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [6]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
aa = boto3.client("accessanalyzer", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ValidatePolicyAPIOnly",
        "Effect": "Allow",
        "Action": ["accessanalyzer:ValidatePolicy", "sts:GetCallerIdentity"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock verification failed.")
    return account_id

def validate_candidate_policy(policy_doc_str):
    paginator = aa.get_paginator("validate_policy")
    categorized = {"ERROR": [], "SECURITY_WARNING": [], "WARNING": [], "SUGGESTION": []}
    for page in paginator.paginate(policyDocument=policy_doc_str, policyType="IDENTITY_POLICY"):
        for finding in page.get("findings", []):
            f_type = finding.get("findingType", "WARNING")
            categorized.setdefault(f_type, []).append(finding.get("issueCode"))
    if categorized["ERROR"] or categorized["SECURITY_WARNING"]:
        raise RuntimeError(f"Policy blocked by best-practice validator: {categorized}")
    print(f"[SUCCESS] Policy passed validation. Findings breakdown: {categorized}")

def run_policy_check():
    verify_account_lock()
    sample_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ScopedReadOnlyS3",
            "Effect": "Allow",
            "Action": ["s3:GetObject"],
            "Resource": "arn:aws:s3:::corp-validated-bucket/*"
        }]
    })
    validate_candidate_policy(sample_policy)

def cleanup_resources():
    verify_account_lock()
    print("[CLEANUP] Stateless policy validation finished; no persistent resources created.")

if __name__ == "__main__":
    run_policy_check()
