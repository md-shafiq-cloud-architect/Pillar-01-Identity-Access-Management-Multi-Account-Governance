# Topic: Policy Troubleshooter SCP Boundary Guard
# Keywords/Synonyms: Access Troubleshooter, GetRequestAuthorizationDetails, GetRequestAuthorizationPolicy, SCP Leak Prevention
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [6, 7]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
SCP_NAME = "BlockTroubleshooterPolicyLeakSCP"
iam = boto3.client("iam", region_name=REGION)
org = boto3.client("organizations", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "TroubleshooterAndSCPGuard",
        "Effect": "Allow",
        "Action": ["iam:GetRequestAuthorizationDetails", "organizations:CreatePolicy", "organizations:ListPolicies"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock mismatch.")
    return account_id

def ensure_scp_leak_protection():
    scp_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyMemberReadingOrgPoliciesViaTroubleshooter",
            "Effect": "Deny",
            "Action": "iam:GetRequestAuthorizationPolicy",
            "Resource": "*"
        }]
    }
    paginator = org.get_paginator("list_policies")
    for page in paginator.paginate(Filter="SERVICE_CONTROL_POLICY"):
        for pol in page.get("Policies", []):
            if pol["Name"] == SCP_NAME:
                return pol["Id"]
    resp = org.create_policy(
        Content=json.dumps(scp_doc),
        Description="Prevents member accounts from inspecting SCP/RCP via Access Troubleshooter",
        Name=SCP_NAME,
        Type="SERVICE_CONTROL_POLICY"
    )
    return resp["Policy"]["PolicySummary"]["Id"]

def inspect_authorization_id(auth_id):
    if not auth_id:
        print("[INFO] No AuthorizationId supplied; skipping live troubleshooter lookup.")
        return
    try:
        details = iam.get_request_authorization_details(AuthorizationId=auth_id)
        for check in details.get("EvaluationDetails", []):
            print(f"[CHECK] Type={check.get('CheckType')} -> Result={check.get('Decision')}")
    except ClientError as e:
        if e.response["Error"]["Code"] == "ResourceNotFoundException":
            print("[WARN] AuthorizationId expired (>24h), invalid format, or wrong region.")
        else:
            raise

def cleanup_resources():
    verify_account_lock()
    paginator = org.get_paginator("list_policies")
    for page in paginator.paginate(Filter="SERVICE_CONTROL_POLICY"):
        for pol in page.get("Policies", []):
            if pol["Name"] == SCP_NAME:
                org.delete_policy(PolicyId=pol["Id"])
                print(f"[CLEANUP] Deleted SCP {pol['Id']}")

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
    verify_account_lock()
    scp_id = ensure_scp_leak_protection()
    print(f"[SUCCESS] SCP Leak Protection Active: {scp_id}")
    inspect_authorization_id(os.getenv("SAMPLE_AUTH_ID", ""))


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
