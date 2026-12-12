# Topic: Subject 06 AWS Control Tower User Guide (code_14_afc_blueprint_hub_guard.py)
# Keywords/Synonyms: Zero-Trust, Least-Privilege, Guardrail, Compliance, Pillar-01-Identity-Access-Management-Multi-Account-Governance
# Cloud, Pillar & Subject: Multi-Cloud | Pillar-01-Identity-Access-Management-Multi-Account-Governance | Subject-06-AWS-Control-Tower-User-Guide
# Linked Notes: Pillar-01-Identity-Access-Management-Multi-Account-Governance/Subject-06-AWS-Control-Tower-User-Guide/README.md

# Keywords: Account Factory Customization, AWSControlTowerBlueprintAccess, TAINTED
import os, json, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
HUB_ACCOUNT_ID = os.environ.get("AFC_HUB_ACCOUNT_ID", "444455556666")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["iam:GetRole", "servicecatalog:SearchProductsAsAdmin", "servicecatalog:ScanProvisionedProducts"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    acct = sts.get_caller_identity()["Account"]
    if acct not in (MGMT_ACCOUNT_ID, HUB_ACCOUNT_ID):
        raise PermissionError(f"AFC Blueprint guard must run in Management or Hub Account, got {acct}")
    return acct

def audit_hub_blueprint_role():
    iam = boto3.client("iam")
    try:
        role = iam.get_role(RoleName="AWSControlTowerBlueprintAccess")["Role"]
        trust_str = json.dumps(role.get("AssumeRolePolicyDocument", {}))
        if MGMT_ACCOUNT_ID not in trust_str:
            return {"Role": "AWSControlTowerBlueprintAccess", "Status": "MISSING_MGMT_TRUST"}
        return {"Role": "AWSControlTowerBlueprintAccess", "Status": "VERIFIED"}
    except ClientError as exc:
        return {"Role": "AWSControlTowerBlueprintAccess", "Error": exc.response["Error"]["Code"]}

def scan_afc_product_types_and_taint():
    sc = boto3.client("servicecatalog")
    legacy_tf = []
    paginator = sc.get_paginator("search_products_as_admin")
    for page in paginator.paginate():
        for p in page.get("ProductViewDetails", []):
            summary = p.get("ProductViewSummary", {})
            if summary.get("Type") == "TERRAFORM_OPEN_SOURCE":
                legacy_tf.append(summary.get("Name"))
    tainted = []
    scan_pag = sc.get_paginator("scan_provisioned_products")
    for page in scan_pag.paginate(AccessLevelFilter={"Key": "Account", "Value": "self"}):
        for prod in page.get("ProvisionedProducts", []):
            if prod.get("Status") == "TAINTED":
                tainted.append(prod["Name"])
    return {"DeprecatedTerraformOpenSourceProducts": legacy_tf, "TaintedBlueprints": tainted}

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
        print(json.dumps({"HubRole": audit_hub_blueprint_role(), "CatalogHealth": scan_afc_product_types_and_taint()}, indent=2))
    finally:
        cleanup_resources()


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
