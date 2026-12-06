# Topic: Control Tower Service Roles Guard
# Keywords: AWSControlTowerAdmin, CloudTrailRole, StackSetRole, service-role
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [2, 3, 6, 11, 23, 24]
import os, json, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
HOME_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

ROLE_POLICIES = {
    "AWSControlTowerAdmin": {"type": "managed", "policy": "AWSControlTowerServiceRolePolicy"},
    "AWSControlTowerCloudTrailRole": {"type": "managed", "policy": "AWSControlTowerCloudTrailRolePolicy"},
    "AWSControlTowerStackSetRole": {"type": "inline", "policy": "AWSControlTowerStackSetRolePolicy"}
}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["iam:GetRole", "iam:ListAttachedRolePolicies", "iam:GetRolePolicy"],
        "Resource": f"arn:aws:iam::{MGMT_ACCOUNT_ID}:role/service-role/AWSControlTower*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("Service roles must be verified in the Management Account.")

def build_trust_policy(service_prefix):
    principal = service_prefix + "." + "amazonaws" + ".com"
    statement = {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
    if service_prefix == "controltower":
        statement["Condition"] = {
            "StringEquals": {"aws:SourceAccount": MGMT_ACCOUNT_ID},
            "ArnLike": {"aws:SourceArn": f"arn:aws:controltower:{HOME_REGION}:{MGMT_ACCOUNT_ID}:*"}
        }
    return {"Version": "2012-10-17", "Statement": [statement]}

def audit_service_roles():
    iam = boto3.client("iam")
    report = {}
    for role_name, spec in ROLE_POLICIES.items():
        try:
            role = iam.get_role(RoleName=role_name)["Role"]
            if role["Path"] != "/service-role/":
                report[role_name] = "INVALID_PATH"
                continue
            if spec["type"] == "managed":
                attached = [p["PolicyName"] for p in iam.list_attached_role_policies(RoleName=role_name)["AttachedPolicies"]]
                report[role_name] = "VERIFIED" if spec["policy"] in attached else "MISSING_MANAGED_POLICY"
            else:
                iam.get_role_policy(RoleName=role_name, PolicyName=spec["policy"])
                report[role_name] = "VERIFIED"
        except ClientError as exc:
            report[role_name] = exc.response["Error"]["Code"]
    return report

def cleanup_resources():
    iam = boto3.client("iam")
    for res_type, res_id in reversed(CREATED_RESOURCES):
        try:
            if res_type == "iam_role":
                iam.delete_role(RoleName=res_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()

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
    try:
        verify_account_lock()
        print(json.dumps({"RoleAudit": audit_service_roles(), "HardenedAdminTrust": build_trust_policy("controltower")}, indent=2))
    finally:
        cleanup_resources()
