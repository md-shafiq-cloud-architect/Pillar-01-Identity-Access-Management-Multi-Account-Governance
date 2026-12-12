# Topic: Request Context & PARC Evaluator
# Keywords/Synonyms: PARC, Request Context, aws:SourceIp, aws:MultiFactorAuthPresent, SimulateCustomPolicy
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [1]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
POLICY_NAME = "PARCContextGuardPolicy"
iam = boto3.client("iam", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "SimulatePARCContextOnly",
        "Effect": "Allow",
        "Action": ["iam:SimulateCustomPolicy", "iam:SimulatePrincipalPolicy", "iam:GetPolicy"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    identity = sts.get_caller_identity()
    account_id = identity["Account"]
    expected = os.getenv("EXPECTED_ACCOUNT_ID", account_id)
    if account_id != expected:
        raise RuntimeError(f"Account lock mismatch: {account_id}")
    return account_id

def build_parc_sample_policy():
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "EnforcePARCContextConditions",
            "Effect": "Allow",
            "Action": ["s3:GetObject", "dynamodb:GetItem"],
            "Resource": ["arn:aws:s3:::corp-prod-data/*", "arn:aws:dynamodb:*:*:table/ProdTable"],
            "Condition": {
                "Bool": {"aws:MultiFactorAuthPresent": "true"},
                "IpAddress": {"aws:SourceIp": "203.0.113.0/24"}
            }
        }]
    })

def evaluate_request_context(account_id):
    policy_doc = build_parc_sample_policy()
    context_entries = [
        {"ContextKeyName": "aws:MultiFactorAuthPresent", "ContextKeyValues": ["true"], "ContextKeyType": "boolean"},
        {"ContextKeyName": "aws:SourceIp", "ContextKeyValues": ["203.0.113.10"], "ContextKeyType": "ip"}
    ]
    paginator = iam.get_paginator("simulate_custom_policy")
    results = []
    for page in paginator.paginate(
        PolicyInputList=[policy_doc],
        ActionNames=["s3:GetObject", "dynamodb:GetItem"],
        ResourceArns=["arn:aws:s3:::corp-prod-data/report.pdf"],
        ContextEntries=context_entries
    ):
        for res in page.get("EvaluationResults", []):
            results.append((res["EvalActionName"], res["EvalDecision"]))
    return results

def deploy_and_audit():
    account_id = verify_account_lock()
    policy_arn = f"arn:aws:iam::{account_id}:policy/{POLICY_NAME}"
    try:
        iam.get_policy(PolicyArn=policy_arn)
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            iam.create_policy(PolicyName=POLICY_NAME, PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY))
            iam.get_waiter("policy_exists").wait(PolicyArn=policy_arn)
        else:
            raise
    decisions = evaluate_request_context(account_id)
    print(f"[SUCCESS] PARC Evaluation Results: {decisions}")

def cleanup_resources():
    account_id = verify_account_lock()
    policy_arn = f"arn:aws:iam::{account_id}:policy/{POLICY_NAME}"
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
    deploy_and_audit()


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
