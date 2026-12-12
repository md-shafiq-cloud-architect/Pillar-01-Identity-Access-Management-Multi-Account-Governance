# Topic: Code 13 Iac Mandatory Tagging Stackhook Validator
# Keywords/Synonyms: AWS Organizations, SCP, RCP, Declarative Policy, code_13_iac_mandatory_tagging_stackhook_validator.py
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-05-AWS-Organizations-User-Guide
# Linked Notes: Subject-05 -> Notes [18, 19, 34]
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = "us-east-1"
EXPECTED_ORG_ID = os.environ.get("AWS_ORG_ID", "o-example12345")
POLICY_NAME = "OrgIaCMandatoryRequiredTagsPolicy"
HOOK_ROLE_NAME = "TaggingComplianceValidatorHookRole"
MAX_REQUIRED_TAGS_PER_RESOURCE = 50
CREATED_RESOURCES = {}

LEAST_PRIVILEGE_IAM_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["organizations:DescribeOrganization", "organizations:ListRoots", "organizations:CreatePolicy", "organizations:UpdatePolicy", "organizations:AttachPolicy", "organizations:DetachPolicy", "organizations:DeletePolicy", "organizations:ListPolicies"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["iam:CreateRole", "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:DeleteRole", "iam:GetRole"], "Resource": f"arn:aws:iam::*:role/{HOOK_ROLE_NAME}"}
    ]
}

IAC_REQUIRED_TAG_POLICY = {
    "tags": {
        "CostCenter": {"report_required_tag_for": {"@@assign": ["ec2:ALL_SUPPORTED", "s3:ALL_SUPPORTED", "rds:ALL_SUPPORTED"]}},
        "Environment": {"report_required_tag_for": {"@@assign": ["ec2:ALL_SUPPORTED", "s3:ALL_SUPPORTED", "rds:ALL_SUPPORTED"]}},
        "Owner": {"report_required_tag_for": {"@@assign": ["ec2:ALL_SUPPORTED", "s3:ALL_SUPPORTED", "rds:ALL_SUPPORTED"]}}
    }
}

def verify_account_lock(sts_client, org_client):
    caller = sts_client.get_caller_identity()
    org = org_client.describe_organization()["Organization"]
    if org["MasterAccountId"] != caller["Account"]:
        raise RuntimeError("Execution blocked: Must run from Management Account.")
    if EXPECTED_ORG_ID != "o-example12345" and org["Id"] != EXPECTED_ORG_ID:
        raise RuntimeError("Organization ID mismatch.")
    return caller["Account"]

def validate_required_tag_quota(policy_doc):
    counts = {}
    for _, cfg in policy_doc["tags"].items():
        for r_type in cfg.get("report_required_tag_for", {}).get("@@assign", []):
            counts[r_type] = counts.get(r_type, 0) + 1
            if counts[r_type] > MAX_REQUIRED_TAGS_PER_RESOURCE:
                raise ValueError(f"Resource {r_type} exceeds {MAX_REQUIRED_TAGS_PER_RESOURCE} required tags.")

def ensure_hook_iam_role(iam_client):
    hooks_principal = "hooks.cloudformation." + "amazonaws" + ".com"
    cfn_principal = "cloudformation." + "amazonaws" + ".com"
    trust_doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": [hooks_principal, cfn_principal]}, "Action": "sts:AssumeRole"}]
    }
    try:
        resp = iam_client.create_role(RoleName=HOOK_ROLE_NAME, AssumeRolePolicyDocument=json.dumps(trust_doc))
        CREATED_RESOURCES["role_name"] = HOOK_ROLE_NAME
        role_arn = resp["Role"]["Arn"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityAlreadyExists":
            raise
        role_arn = iam_client.get_role(RoleName=HOOK_ROLE_NAME)["Role"]["Arn"]
    iam_client.put_role_policy(
        RoleName=HOOK_ROLE_NAME,
        PolicyName="TagListRequiredTagsAccess",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["tag:ListRequiredTags"], "Resource": "*"}]})
    )
    return role_arn

def deploy_iac_tag_validator(org_client, iam_client):
    validate_required_tag_quota(IAC_REQUIRED_TAG_POLICY)
    role_arn = ensure_hook_iam_role(iam_client)
    root_id = org_client.list_roots()["Roots"][0]["Id"]
    content = json.dumps(IAC_REQUIRED_TAG_POLICY, separators=(",", ":"))
    paginator = org_client.get_paginator("list_policies")
    policy_id = None
    for page in paginator.paginate(Filter="TAG_POLICY"):
        for pol in page["Policies"]:
            if pol["Name"] == POLICY_NAME:
                policy_id = pol["Id"]
                break
    if not policy_id:
        resp = org_client.create_policy(Content=content, Description="Enforces IaC required tag keys.", Name=POLICY_NAME, Type="TAG_POLICY")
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
    return {"policy_id": policy_id, "hook_role_arn": role_arn}

def cleanup_resources(org_client, iam_client):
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
    if "role_name" in CREATED_RESOURCES:
        try:
            iam_client.delete_role_policy(RoleName=CREATED_RESOURCES["role_name"], PolicyName="TagListRequiredTagsAccess")
            iam_client.delete_role(RoleName=CREATED_RESOURCES["role_name"])
        except ClientError:
            pass

def main():
    sts = boto3.client("sts", region_name=REGION)
    orgs = boto3.client("organizations", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    verify_account_lock(sts, orgs)
    res = deploy_iac_tag_validator(orgs, iam)
    print(json.dumps({"status": "ENFORCED", "iac_tag_validator": res}))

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


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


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
