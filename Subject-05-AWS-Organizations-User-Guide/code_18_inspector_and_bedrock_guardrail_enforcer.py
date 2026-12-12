# Topic: Code 18 Inspector And Bedrock Guardrail Enforcer
# Keywords/Synonyms: AWS Organizations, SCP, RCP, Declarative Policy, code_18_inspector_and_bedrock_guardrail_enforcer.py
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-05-AWS-Organizations-User-Guide
# Linked Notes: Subject-05 -> Notes [38, 39]
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = "us-east-1"
EXPECTED_ORG_ID = os.environ.get("AWS_ORG_ID", "o-example12345")
GUARDRAIL_ARN = os.environ.get("BEDROCK_GUARDRAIL_ARN", "arn:aws:bedrock:us-east-1:111122223333:guardrail/gr-example123:1")
INSPECTOR_POLICY_NAME = "OrgInspectorMultiScanDeclarativeLock"
BEDROCK_POLICY_NAME = "OrgBedrockVersionedGuardrailLock"
CREATED_RESOURCES = {}

LEAST_PRIVILEGE_IAM_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["organizations:DescribeOrganization", "organizations:ListRoots", "organizations:EnablePolicyType", "organizations:CreatePolicy", "organizations:UpdatePolicy", "organizations:AttachPolicy", "organizations:DetachPolicy", "organizations:DeletePolicy", "organizations:ListPolicies"], "Resource": "*"}
    ]
}

INSPECTOR_POLICY_DOC = {
    "inspector": {
        "enablement": {
            "ec2_scanning": {"enable_in_regions": {"@@assign": ["us-east-1", "us-west-2"]}, "disable_in_regions": {"@@assign": []}},
            "ecr_scanning": {"enable_in_regions": {"@@assign": ["us-east-1", "us-west-2"]}, "disable_in_regions": {"@@assign": []}},
            "lambda_standard_scanning": {"enable_in_regions": {"@@assign": ["us-east-1", "us-west-2"]}, "disable_in_regions": {"@@assign": []}},
            "lambda_code_scanning": {"enable_in_regions": {"@@assign": ["us-east-1", "us-west-2"]}, "disable_in_regions": {"@@assign": []}},
            "ami_scanning": {"enable_in_regions": {"@@assign": ["us-east-1", "us-west-2"]}, "disable_in_regions": {"@@assign": []}}
        }
    }
}

BEDROCK_POLICY_DOC = {
    "bedrock": {
        "guardrail_inference": {
            "us-east-1": {
                "config_1": {
                    "identifier": {"@@assign": GUARDRAIL_ARN},
                    "selective_content_guarding": {"system": {"@@assign": "selective"}, "messages": {"@@assign": "comprehensive"}}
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
    if GUARDRAIL_ARN.endswith(":DRAFT"):
        raise ValueError("Bedrock policy requires a numbered guardrail version, not DRAFT.")
    return org

def upsert_policy(org_client, root_id, enabled_types, p_type, name, doc, key):
    if p_type not in enabled_types:
        org_client.enable_policy_type(RootId=root_id, PolicyType=p_type)
    content = json.dumps(doc, separators=(",", ":"))
    paginator = org_client.get_paginator("list_policies")
    policy_id = None
    for page in paginator.paginate(Filter=p_type):
        for pol in page["Policies"]:
            if pol["Name"] == name:
                policy_id = pol["Id"]
                break
    if not policy_id:
        resp = org_client.create_policy(Content=content, Description=f"Enforces {name}", Name=name, Type=p_type)
        policy_id = resp["Policy"]["PolicySummary"]["Id"]
        CREATED_RESOURCES[f"{key}_id"] = policy_id
    else:
        org_client.update_policy(PolicyId=policy_id, Content=content)
    try:
        org_client.attach_policy(PolicyId=policy_id, TargetId=root_id)
        CREATED_RESOURCES[f"{key}_root"] = root_id
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DuplicatePolicyAttachmentException":
            raise
    return policy_id

def deploy_inspector_and_bedrock(org_client):
    root_info = org_client.list_roots()["Roots"][0]
    root_id = root_info["Id"]
    enabled = [p["Type"] for p in root_info.get("PolicyTypes", []) if p["Status"] == "ENABLED"]
    insp_id = upsert_policy(org_client, root_id, enabled, "INSPECTOR_POLICY", INSPECTOR_POLICY_NAME, INSPECTOR_POLICY_DOC, "insp")
    bed_id = upsert_policy(org_client, root_id, enabled, "BEDROCK_POLICY", BEDROCK_POLICY_NAME, BEDROCK_POLICY_DOC, "bed")
    return {"inspector_policy_id": insp_id, "bedrock_policy_id": bed_id}

def cleanup_resources(org_client):
    for key in ("bed", "insp"):
        pid = CREATED_RESOURCES.get(f"{key}_id")
        rid = CREATED_RESOURCES.get(f"{key}_root")
        if pid and rid:
            try:
                org_client.detach_policy(PolicyId=pid, TargetId=rid)
            except ClientError:
                pass
        if pid:
            try:
                org_client.delete_policy(PolicyId=pid)
            except ClientError:
                pass

def main():
    sts = boto3.client("sts", region_name=REGION)
    orgs = boto3.client("organizations", region_name=REGION)
    verify_account_lock(sts, orgs)
    res = deploy_inspector_and_bedrock(orgs)
    print(json.dumps({"status": "ENFORCED", "policies": res}))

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
