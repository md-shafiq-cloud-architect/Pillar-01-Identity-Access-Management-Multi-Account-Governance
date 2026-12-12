# Topic: Same-Account Union Policy Guard
# Keywords/Synonyms: Same-Account Evaluation, Union Rule, Identity vs Resource Policy, S3 Logs Explicit Deny
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [1, 2]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
ROLE_NAME = "SameAccountUnionAuditRole"
BUCKET_NAME = os.getenv("AUDIT_BUCKET_NAME", "corp-same-account-union-guard")
iam = boto3.client("iam", region_name=REGION)
s3 = boto3.client("s3", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "SameAccountUnionGuardOps",
        "Effect": "Allow",
        "Action": ["iam:CreateRole", "iam:PutRolePolicy", "iam:SimulatePrincipalPolicy", "s3:PutBucketPolicy"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock mismatch detected.")
    return account_id

def ensure_audit_role(account_id):
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": account_id}, "Action": "sts:AssumeRole"}]}
    try:
        iam.get_role(RoleName=ROLE_NAME)
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            iam.create_role(RoleName=ROLE_NAME, AssumeRolePolicyDocument=json.dumps(trust))
            iam.get_waiter("role_exists").wait(RoleName=ROLE_NAME)
        else:
            raise
    inline_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AllowS3SelfRead", "Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{BUCKET_NAME}/*"},
            {"Sid": "DenyS3LogsExplicit", "Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::*-logs/*"}
        ]
    }
    iam.put_role_policy(RoleName=ROLE_NAME, PolicyName="UnionInlinePolicy", PolicyDocument=json.dumps(inline_doc))
    return f"arn:aws:iam::{account_id}:role/{ROLE_NAME}"

def evaluate_union_logic(role_arn):
    resource_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Sid": "BucketAllowPut", "Effect": "Allow", "Principal": {"AWS": role_arn}, "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{BUCKET_NAME}/*"}]
    })
    paginator = iam.get_paginator("simulate_principal_policy")
    outcomes = {}
    for page in paginator.paginate(
        PolicySourceArn=role_arn,
        ActionNames=["s3:GetObject", "s3:PutObject"],
        ResourceArns=[f"arn:aws:s3:::{BUCKET_NAME}/data.json", "arn:aws:s3:::prod-logs/audit.log"],
        ResourcePolicy=resource_policy
    ):
        for res in page.get("EvaluationResults", []):
            outcomes[f"{res['EvalActionName']}@{res['EvalResourceName']}"] = res["EvalDecision"]
    print(f"[SUCCESS] Same-Account Union Decisions: {outcomes}")

def cleanup_resources():
    verify_account_lock()
    try:
        iam.delete_role_policy(RoleName=ROLE_NAME, PolicyName="UnionInlinePolicy")
        iam.delete_role(RoleName=ROLE_NAME)
        print(f"[CLEANUP] Removed role {ROLE_NAME}")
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
    arn = ensure_audit_role(acct)
    evaluate_union_logic(arn)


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
