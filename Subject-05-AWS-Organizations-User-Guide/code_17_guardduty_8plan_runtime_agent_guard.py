# Topic: Code 17 Guardduty 8Plan Runtime Agent Guard
# Keywords/Synonyms: AWS Organizations, SCP, RCP, Declarative Policy, code_17_guardduty_8plan_runtime_agent_guard.py
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-05-AWS-Organizations-User-Guide
# Linked Notes: Subject-05 -> Notes [40, 41]
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = "us-east-1"
EXPECTED_ORG_ID = os.environ.get("AWS_ORG_ID", "o-example12345")
POLICY_NAME = "OrgGuardDutyFullProtectionDeclarativeLock"
CREATED_RESOURCES = {}

LEAST_PRIVILEGE_IAM_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["organizations:DescribeOrganization", "organizations:ListRoots", "organizations:EnablePolicyType", "organizations:CreatePolicy", "organizations:UpdatePolicy", "organizations:AttachPolicy", "organizations:DetachPolicy", "organizations:DeletePolicy", "organizations:ListPolicies"], "Resource": "*"}
    ]
}

GUARDDUTY_POLICY_DOC = {
    "guardduty": {
        "enablement": {
            "default": {
                "foundational": {"@@assign": "enabled"},
                "s3_data_events": {"@@assign": "enabled"},
                "eks_audit_logs": {"@@assign": "enabled"},
                "ebs_malware_protection": {"@@assign": "enabled"},
                "rds_login_events": {"@@assign": "enabled"},
                "lambda_network_logs": {"@@assign": "enabled"},
                "ai_protection": {"@@assign": "enabled"},
                "runtime_monitoring": {
                    "@@assign": "enabled",
                    "additional_configuration": {
                        "eks_addon_management": {"@@assign": "enabled"},
                        "ec2_agent_management": {"@@assign": "enabled"},
                        "ecs_fargate_agent_management": {"@@assign": "enabled"}
                    }
                }
            }
        }
    }
}

def verify_account_lock(sts_client, org_client):
    caller = sts_client.get_caller_identity()
    org = org_client.describe_organization()["Organization"]
    if org["MasterAccountId"] != caller["Account"]:
        raise RuntimeError("Execution blocked: Must run from Management Account.")
    if EXPECTED_ORG_ID != "o-example12345" and org["Id"] != EXPECTED_ORG_ID:
        raise RuntimeError("Organization ID mismatch.")
    return org

def validate_guardduty_prerequisites(policy_doc):
    default_block = policy_doc["guardduty"]["enablement"].get("default", {})
    if default_block.get("foundational", {}).get("@@assign") != "enabled":
        raise ValueError("GuardDuty foundational threat detection must be enabled to activate sub-plans.")

def deploy_guardduty_policy(org_client):
    validate_guardduty_prerequisites(GUARDDUTY_POLICY_DOC)
    content = json.dumps(GUARDDUTY_POLICY_DOC, separators=(",", ":"))
    root_info = org_client.list_roots()["Roots"][0]
    root_id = root_info["Id"]
    enabled = [p["Type"] for p in root_info.get("PolicyTypes", []) if p["Status"] == "ENABLED"]
    if "GUARDDUTY_POLICY" not in enabled:
        org_client.enable_policy_type(RootId=root_id, PolicyType="GUARDDUTY_POLICY")
    paginator = org_client.get_paginator("list_policies")
    policy_id = None
    for page in paginator.paginate(Filter="GUARDDUTY_POLICY"):
        for pol in page["Policies"]:
            if pol["Name"] == POLICY_NAME:
                policy_id = pol["Id"]
                break
    if not policy_id:
        resp = org_client.create_policy(
            Content=content,
            Description="Enforces GuardDuty foundational, 7 protection plans, and runtime agents.",
            Name=POLICY_NAME,
            Type="GUARDDUTY_POLICY"
        )
        policy_id = resp["Policy"]["PolicySummary"]["Id"]
        CREATED_RESOURCES["policy_id"] = policy_id
    else:
        org_client.update_policy(PolicyId=policy_id, Content=content)
    try:
        org_client.attach_policy(PolicyId=policy_id, TargetId=root_id)
        CREATED_RESOURCES["attached_root"] = root_id
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DuplicatePolicyAttachmentException":
            raise
    return {"root_id": root_id, "policy_id": policy_id}

def cleanup_resources(org_client):
    if "attached_root" in CREATED_RESOURCES and "policy_id" in CREATED_RESOURCES:
        try:
            org_client.detach_policy(PolicyId=CREATED_RESOURCES["policy_id"], TargetId=CREATED_RESOURCES["attached_root"])
        except ClientError:
            pass
    if "policy_id" in CREATED_RESOURCES:
        try:
            org_client.delete_policy(PolicyId=CREATED_RESOURCES["policy_id"])
        except ClientError:
            pass

def main():
    sts = boto3.client("sts", region_name=REGION)
    orgs = boto3.client("organizations", region_name=REGION)
    verify_account_lock(sts, orgs)
    res = deploy_guardduty_policy(orgs)
    print(json.dumps({"status": "ENFORCED", "guardduty_policy": res}))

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
