# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [1, 20]
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
POLICY_NAME = os.environ.get("GUARD_POLICY_NAME", "Subject03ValidatedUtf8Policy")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ValidatePolicyGrammarWithAccessAnalyzer",
            "Effect": "Allow",
            "Action": ["access-analyzer:ValidatePolicy", "iam:ListPolicies", "iam:GetPolicyVersion"],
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

def verify_utf8_and_analyzer(analyzer_client, policy_doc, policy_type="IDENTITY_POLICY"):
    raw_json = json.dumps(policy_doc, ensure_ascii=False)
    raw_json.encode("utf-8")
    blocking_findings = []
    paginator = analyzer_client.get_paginator("validate_policy")
    for page in paginator.paginate(policyDocument=raw_json, policyType=policy_type):
        for finding in page.get("findings", []):
            if finding.get("findingType") in ("ERROR", "SECURITY_WARNING"):
                blocking_findings.append(f"{finding['findingType']}: {finding['issueCode']} - {finding['findingDetails']}")
    return blocking_findings

def enforce_access_analyzer_validation():
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    analyzer = boto3.client("accessanalyzer", region_name=REGION)
    created_arns = []
    try:
        account_id = verify_account_lock(sts)
        issues = verify_utf8_and_analyzer(analyzer, LEAST_PRIVILEGE_POLICY, "IDENTITY_POLICY")
        if issues:
            raise ValueError(f"Baseline policy failed Access Analyzer check: {issues}")
        policy_arn = f"arn:aws:iam::{account_id}:policy/{POLICY_NAME}"
        try:
            iam.get_policy(PolicyArn=policy_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                resp = iam.create_policy(PolicyName=POLICY_NAME, PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY))
                created_arns.append(resp["Policy"]["Arn"])
        iam_pager = iam.get_paginator("list_policies")
        for page in iam_pager.paginate(Scope="Local"):
            for pol in page.get("Policies", []):
                ver = iam.get_policy_version(PolicyArn=pol["Arn"], VersionId=pol["DefaultVersionId"])
                findings = verify_utf8_and_analyzer(analyzer, ver["PolicyVersion"]["Document"])
                if findings:
                    print(f"[ANALYZER_FINDING] {pol['PolicyName']}: {findings}")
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
    artifacts = enforce_access_analyzer_validation()
    cleanup_resources(iam_handle, artifacts)