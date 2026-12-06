# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [1, 2, 6]
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
POLICY_NAME = os.environ.get("GUARD_POLICY_NAME", "Subject03GrammarBaselineGuard")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AuditCustomerManagedPolicies",
            "Effect": "Allow",
            "Action": ["iam:ListPolicies", "iam:GetPolicy", "iam:GetPolicyVersion"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    expected_acct = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
    identity = sts_client.get_caller_identity()
    actual_acct = identity["Account"]
    if actual_acct != expected_acct:
        raise RuntimeError(f"Account lock mismatch: {actual_acct} != {expected_acct}")
    return actual_acct

def lint_policy_grammar(policy_doc):
    violations = []
    if policy_doc.get("Version") != "2012-10-17":
        violations.append("Invalid or legacy Version element; must be 2012-10-17")
    statements = policy_doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if not statements:
        violations.append("Missing required Statement element")
    exclusive_pairs = [("Action", "NotAction"), ("Principal", "NotPrincipal"), ("Resource", "NotResource")]
    for idx, stmt in enumerate(statements):
        if stmt.get("Effect") not in ("Allow", "Deny"):
            violations.append(f"Stmt[{idx}] invalid Effect case; must be Allow or Deny")
        for left, right in exclusive_pairs:
            if left in stmt and right in stmt:
                violations.append(f"Stmt[{idx}] violates mutual exclusivity: {left} & {right}")
    return violations

def enforce_grammar_guard():
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    created_arns = []
    try:
        account_id = verify_account_lock(sts)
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
                issues = lint_policy_grammar(ver["PolicyVersion"]["Document"])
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
    artifacts = enforce_grammar_guard()
    cleanup_resources(iam_handle, artifacts)