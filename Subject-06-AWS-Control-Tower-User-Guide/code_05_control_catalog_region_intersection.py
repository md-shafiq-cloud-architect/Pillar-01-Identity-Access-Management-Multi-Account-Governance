# Topic: Control Catalog Region Intersection
# Keywords: DeployableRegions, GovernedRegions, ControlCatalog, TargetRegions
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [5, 6, 24, 32]
import os, json, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
GOVERNED_REGIONS = {"us-east-1", "us-west-2", "ap-south-1"}
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["controlcatalog:GetControl", "controlcatalog:ListControls", "controltower:GetEnabledControl"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("Control catalog scanner must run in the Management Account.")

def get_effective_control_regions(control_arn):
    catalog = boto3.client("controlcatalog")
    try:
        meta = catalog.get_control(ControlArn=control_arn)
        deployable = set(meta.get("RegionConfiguration", {}).get("DeployableRegions", []))
        scope = meta.get("RegionConfiguration", {}).get("Scope", "REGIONAL")
        if scope == "GLOBAL":
            return sorted(list(GOVERNED_REGIONS))
        return sorted(list(GOVERNED_REGIONS.intersection(deployable)))
    except ClientError as exc:
        raise RuntimeError(f"Catalog lookup failed: {exc.response['Error']['Code']}")

def audit_enabled_control_targets(enabled_control_arn):
    ct = boto3.client("controltower")
    try:
        details = ct.get_enabled_control(enabledControlIdentifier=enabled_control_arn)["enabledControlDetails"]
        active_targets = sorted(details.get("targetRegions", []))
        expected_targets = get_effective_control_regions(details["controlIdentifier"])
        return {
            "Control": details["controlIdentifier"],
            "ActiveTargetRegions": active_targets,
            "ExpectedIntersection": expected_targets,
            "Synced": active_targets == expected_targets
        }
    except ClientError as exc:
        return {"Error": exc.response["Error"]["Code"], "Arn": enabled_control_arn}

def list_catalog_controls_summary(max_items=20):
    catalog = boto3.client("controlcatalog")
    paginator = catalog.get_paginator("list_controls")
    items = []
    for page in paginator.paginate():
        for ctrl in page.get("Controls", []):
            items.append({"Arn": ctrl["Arn"], "Behavior": ctrl.get("Behavior"), "Severity": ctrl.get("Severity")})
            if len(items) >= max_items:
                return items
    return items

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
        print(json.dumps({"GovernedRegions": sorted(list(GOVERNED_REGIONS)), "CatalogSample": list_catalog_controls_summary(5)}, indent=2))
    finally:
        cleanup_resources()
