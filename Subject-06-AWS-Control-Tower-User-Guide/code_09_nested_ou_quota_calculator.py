# Topic: Nested OU Quota Calculator
# Keywords: 5 Nested OU Levels, 10 SCP Limit, 150000 Account Region Matrix
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [5, 6, 12, 21, 33]
import os, json, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
MAX_OU_DEPTH = 5
MAX_SCP_PER_OU = 10
MAX_ACCOUNT_REGION_PRODUCT = 150000
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["organizations:ListParents", "organizations:ListPoliciesForTarget", "organizations:ListAccountsForParent"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("OU quota guard must run in the Management Account.")

def get_ou_nesting_depth(ou_id):
    org = boto3.client("organizations")
    depth = 0
    current = ou_id
    while True:
        parents = org.list_parents(ChildId=current).get("Parents", [])
        if not parents:
            break
        parent = parents[0]
        if parent["Type"] == "ROOT":
            depth += 1
            break
        depth += 1
        current = parent["Id"]
        if depth > MAX_OU_DEPTH:
            break
    return depth

def audit_ou_quotas(ou_id, governed_region_count=15):
    org = boto3.client("organizations")
    depth = get_ou_nesting_depth(ou_id)
    scps = org.list_policies_for_target(TargetId=ou_id, Filter="SERVICE_CONTROL_POLICY").get("Policies", [])
    paginator = org.get_paginator("list_accounts_for_parent")
    acct_count = sum(len(p.get("Accounts", [])) for p in paginator.paginate(ParentId=ou_id))
    max_supported_accts = min(1000, MAX_ACCOUNT_REGION_PRODUCT // max(1, governed_region_count))
    return {
        "OU_ID": ou_id,
        "NestingDepth": depth,
        "DepthValid": depth <= MAX_OU_DEPTH,
        "AttachedSCPs": len(scps),
        "SCPQuotaValid": len(scps) <= MAX_SCP_PER_OU,
        "CurrentAccounts": acct_count,
        "MaxAccountsForRegions": max_supported_accts,
        "CapacityValid": acct_count <= max_supported_accts
    }

def cleanup_resources():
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
        print(json.dumps({"MaxDepth": MAX_OU_DEPTH, "MaxSCPs": MAX_SCP_PER_OU, "MaxMatrix": MAX_ACCOUNT_REGION_PRODUCT}, indent=2))
    finally:
        cleanup_resources()
