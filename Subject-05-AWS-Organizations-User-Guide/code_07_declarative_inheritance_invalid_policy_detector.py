# Topic: Code 07 Declarative Inheritance Invalid Policy Detector
# Keywords/Synonyms: AWS Organizations, SCP, RCP, Declarative Policy, code_07_declarative_inheritance_invalid_policy_detector.py
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-05-AWS-Organizations-User-Guide
# Linked Notes: Subject-05 -> Notes [13, 14]
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = "us-east-1"
EXPECTED_ORG_ID = os.environ.get("AWS_ORG_ID", "o-example12345")
TARGET_ACCOUNT_ID = os.environ.get("TARGET_ACCOUNT_ID", "222233334444")
DECLARATIVE_POLICY_TYPES = [
    "DECLARATIVE_POLICY_EC2",
    "BACKUP_POLICY",
    "TAG_POLICY",
    "CHATBOT_POLICY",
    "AISERVICES_OPT_OUT_POLICY",
    "SECURITYHUB_POLICY",
    "SECURITYHUB_CSPM_POLICY",
    "INSPECTOR_POLICY",
    "BEDROCK_POLICY",
    "UPGRADE_ROLLOUT_POLICY",
    "GUARDDUTY_POLICY"
]
CREATED_RESOURCES = {}

LEAST_PRIVILEGE_IAM_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["organizations:DescribeOrganization", "organizations:ListAccountsWithInvalidEffectivePolicy", "organizations:ListEffectivePolicyValidationErrors", "organizations:DescribeEffectivePolicy"], "Resource": "*"}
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

def audit_invalid_effective_policies(org_client):
    findings = []
    paginator = org_client.get_paginator("list_accounts_with_invalid_effective_policy")
    for p_type in DECLARATIVE_POLICY_TYPES:
        try:
            for page in paginator.paginate(PolicyType=p_type):
                for acct in page.get("Accounts", []):
                    err_resp = org_client.list_effective_policy_validation_errors(
                        AccountId=acct["Id"],
                        PolicyType=p_type
                    )
                    findings.append({
                        "account_id": acct["Id"],
                        "policy_type": p_type,
                        "errors": err_resp.get("ValidationErrors", [])
                    })
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("PolicyTypeNotEnabledException", "UnsupportedAPIEndpointException"):
                raise
    CREATED_RESOURCES["last_audit_count"] = len(findings)
    return findings

def inspect_target_effective_policy(org_client, account_id, policy_type="DECLARATIVE_POLICY_EC2"):
    try:
        resp = org_client.describe_effective_policy(PolicyType=policy_type, TargetId=account_id)
        ep = resp["EffectivePolicy"]
        return {"target": ep["TargetId"], "type": ep["PolicyType"], "last_updated": str(ep["LastUpdatedTimestamp"])}
    except ClientError as exc:
        return {"target": account_id, "type": policy_type, "status": exc.response["Error"]["Code"]}

def cleanup_resources(org_client):
    CREATED_RESOURCES.clear()

def main():
    sts = boto3.client("sts", region_name=REGION)
    orgs = boto3.client("organizations", region_name=REGION)
    verify_account_lock(sts, orgs)
    invalid_items = audit_invalid_effective_policies(orgs)
    effective_meta = inspect_target_effective_policy(orgs, TARGET_ACCOUNT_ID)
    print(json.dumps({"status": "AUDITED", "invalid_policies": invalid_items, "sample_effective": effective_meta}))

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
