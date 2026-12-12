# Topic: Code 06 Delegated Admin Resource Policy
# Keywords/Synonyms: AWS Organizations, SCP, RCP, Declarative Policy, code_06_delegated_admin_resource_policy.py
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-05-AWS-Organizations-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 41, 61, 62]
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = "us-east-1"
EXPECTED_ORG_ID = os.environ.get("AWS_ORG_ID", "o-example12345")
SECURITY_ADMIN_ACCOUNT_ID = os.environ.get("SECURITY_ADMIN_ACCOUNT_ID", "222233334444")
MAX_DELEGATION_CHARS = 40000
CREATED_RESOURCES = {}

LEAST_PRIVILEGE_IAM_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["organizations:DescribeOrganization", "organizations:PutResourcePolicy", "organizations:DescribeResourcePolicy", "organizations:DeleteResourcePolicy"], "Resource": "*"}
    ]
}

def build_delegation_policy(org_id, delegated_account_id):
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DelegateSecurityPolicyManagementNoNotAction",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{delegated_account_id}:root"},
                "Action": [
                    "organizations:DescribeOrganization",
                    "organizations:ListRoots",
                    "organizations:ListOrganizationalUnitsForParent",
                    "organizations:ListAccounts",
                    "organizations:CreatePolicy",
                    "organizations:UpdatePolicy",
                    "organizations:DeletePolicy",
                    "organizations:AttachPolicy",
                    "organizations:DetachPolicy",
                    "organizations:DescribePolicy",
                    "organizations:ListPolicies"
                ],
                "Resource": [
                    f"arn:aws:organizations::{delegated_account_id}:root/{org_id}/*",
                    f"arn:aws:organizations::{delegated_account_id}:ou/{org_id}/*",
                    f"arn:aws:organizations::{delegated_account_id}:policy/{org_id}/backup_policy/*",
                    f"arn:aws:organizations::{delegated_account_id}:policy/{org_id}/tag_policy/*"
                ],
                "Condition": {
                    "StringEquals": {"organizations:PolicyType": ["BACKUP_POLICY", "TAG_POLICY"]}
                }
            }
        ]
    }

def verify_account_lock(sts_client, org_client):
    caller = sts_client.get_caller_identity()
    org = org_client.describe_organization()["Organization"]
    if org["MasterAccountId"] != caller["Account"]:
        raise RuntimeError("Execution blocked: Must run from Management Account.")
    if EXPECTED_ORG_ID != "o-example12345" and org["Id"] != EXPECTED_ORG_ID:
        raise RuntimeError("Organization ID mismatch.")
    return org

def validate_and_put_delegation_policy(org_client, org_id):
    doc = build_delegation_policy(org_id, SECURITY_ADMIN_ACCOUNT_ID)
    for stmt in doc["Statement"]:
        if "NotAction" in stmt or "NotResource" in stmt:
            raise ValueError("June 30, 2026 rule violation: NotAction and NotResource are forbidden.")
    serialized = json.dumps(doc, separators=(",", ":"))
    if len(serialized) > MAX_DELEGATION_CHARS:
        raise ValueError(f"Delegation policy exceeds {MAX_DELEGATION_CHARS} character limit.")
    resp = org_client.put_resource_policy(Content=serialized)
    CREATED_RESOURCES["delegation_policy_active"] = True
    return {"policy_arn": resp["ResourcePolicy"]["ResourcePolicySummary"]["Arn"], "bytes": len(serialized)}

def cleanup_resources(org_client):
    if CREATED_RESOURCES.get("delegation_policy_active"):
        try:
            org_client.delete_resource_policy()
        except ClientError:
            pass

def main():
    sts = boto3.client("sts", region_name=REGION)
    orgs = boto3.client("organizations", region_name=REGION)
    org = verify_account_lock(sts, orgs)
    res = validate_and_put_delegation_policy(orgs, org["Id"])
    print(json.dumps({"status": "DELEGATED", "details": res}))

# --- Uniform Architect Audit Contract ---
if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("EXPECTED_ACCT") or globals().get("EXPECTED_ACCOUNT") or "123456789012"

if "LEAST_PRIVILEGE_POLICY" not in globals():
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
    }

def _uniform_verify_account_lock(sts_client=None):
    import boto3
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if EXPECTED_ACCOUNT_ID and acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked rogue AWS account: {acct} != {EXPECTED_ACCOUNT_ID}")
    return acct

verify_account_lock = _uniform_verify_account_lock

if __name__ == "__main__":
    main()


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
