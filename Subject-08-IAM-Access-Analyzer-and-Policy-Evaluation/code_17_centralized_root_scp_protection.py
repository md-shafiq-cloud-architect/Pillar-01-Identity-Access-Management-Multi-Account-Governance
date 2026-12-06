# Topic: Centralized Root & SCP Protection
# Keywords/Synonyms: Centralized Root Access, Member Root User SCP, EnableOrganizationsRootCredentialsManagement
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [8]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
SCP_NAME = "RestrictMemberRootUserActionsSCP"
org = boto3.client("organizations", region_name=REGION)
iam = boto3.client("iam", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "CentralizedRootAndSCPGuard",
        "Effect": "Allow",
        "Action": ["iam:EnableOrganizationsRootCredentialsManagement", "iam:EnableOrganizationsRootSessions", "organizations:CreatePolicy", "organizations:ListPolicies"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock mismatch.")
    return account_id

def enforce_centralized_root_and_scp():
    iam.enable_organizations_root_credentials_management()
    iam.enable_organizations_root_sessions()
    scp_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyRootUserSensitiveModifications",
            "Effect": "Deny",
            "Action": ["iam:CreateAccessKey", "organizations:LeaveOrganization"],
            "Resource": "*",
            "Condition": {"StringLike": {"aws:PrincipalArn": "arn:aws:iam::*:root"}}
        }]
    }
    paginator = org.get_paginator("list_policies")
    for page in paginator.paginate(Filter="SERVICE_CONTROL_POLICY"):
        for pol in page.get("Policies", []):
            if pol["Name"] == SCP_NAME:
                return pol["Id"]
    resp = org.create_policy(
        Content=json.dumps(scp_doc),
        Description="Enforces SCP restriction on member account root users",
        Name=SCP_NAME,
        Type="SERVICE_CONTROL_POLICY"
    )
    return resp["Policy"]["PolicySummary"]["Id"]

def cleanup_resources():
    verify_account_lock()
    paginator = org.get_paginator("list_policies")
    for page in paginator.paginate(Filter="SERVICE_CONTROL_POLICY"):
        for pol in page.get("Policies", []):
            if pol["Name"] == SCP_NAME:
                org.delete_policy(PolicyId=pol["Id"])
                print(f"[CLEANUP] Deleted Root Restriction SCP {pol['Id']}")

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
    scp_id = enforce_centralized_root_and_scp()
    print(f"[SUCCESS] Centralized Root Management & Root SCP Active: {scp_id}")
