# Topic: Explicit Deny Override Validator
# Keywords/Synonyms: Explicit Deny vs Implicit Deny, Effect Deny Precedence, IAM Credential Report Block
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [2]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
GUARD_POLICY_NAME = "ExplicitDenyReportsGuard"
iam = boto3.client("iam", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ExplicitDenyValidatorOps",
        "Effect": "Allow",
        "Action": ["iam:CreatePolicy", "iam:GetPolicy", "iam:DeletePolicy", "iam:SimulateCustomPolicy"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock mismatch.")
    return account_id

def deploy_explicit_deny_policy(account_id):
    policy_arn = f"arn:aws:iam::{account_id}:policy/{GUARD_POLICY_NAME}"
    deny_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyAllIAMReportsExplicit",
            "Effect": "Deny",
            "Action": ["iam:*Report", "iam:DeleteAccountPasswordPolicy"],
            "Resource": "*"
        }]
    }
    try:
        iam.get_policy(PolicyArn=policy_arn)
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            iam.create_policy(PolicyName=GUARD_POLICY_NAME, PolicyDocument=json.dumps(deny_doc))
            iam.get_waiter("policy_exists").wait(PolicyArn=policy_arn)
        else:
            raise
    return json.dumps(deny_doc)

def validate_override_precedence(deny_policy_json):
    broad_allow_json = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["iam:GenerateCredentialReport", "iam:GetUser"], "Resource": "*"}]
    })
    paginator = iam.get_paginator("simulate_custom_policy")
    for page in paginator.paginate(
        PolicyInputList=[broad_allow_json, deny_policy_json],
        ActionNames=["iam:GenerateCredentialReport", "iam:GetUser", "iam:CreateAccessKey"]
    ):
        for res in page.get("EvaluationResults", []):
            action, decision = res["EvalActionName"], res["EvalDecision"]
            if action == "iam:GenerateCredentialReport" and decision != "explicitDeny":
                raise RuntimeError("Explicit Deny failed to override Allow statement.")
            print(f"[AUDIT] Action={action} -> Decision={decision}")

def cleanup_resources():
    account_id = verify_account_lock()
    policy_arn = f"arn:aws:iam::{account_id}:policy/{GUARD_POLICY_NAME}"
    try:
        iam.delete_policy(PolicyArn=policy_arn)
        print(f"[CLEANUP] Deleted policy {policy_arn}")
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
            raise

# --- Uniform Architect Audit Contract ---
if "EXPECTED_ACCOUNT_ID" not in globals() or not globals().get("EXPECTED_ACCOUNT_ID"):
    EXPECTED_ACCOUNT_ID = globals().get("EXPECTED_ACCT") or globals().get("EXPECTED_ACCOUNT") or "123456789012"

def _uniform_verify_account_lock(sts_client=None):
    import boto3
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if EXPECTED_ACCOUNT_ID and acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked rogue AWS account: {acct} != {EXPECTED_ACCOUNT_ID}")
    return acct

verify_account_lock = _uniform_verify_account_lock

if __name__ == "__main__":
    acct = verify_account_lock()
    doc = deploy_explicit_deny_policy(acct)
    validate_override_precedence(doc)
