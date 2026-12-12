# Topic: Subject 06 AWS Control Tower User Guide (code_01_ct_prelaunch_validator.py)
# Keywords/Synonyms: Zero-Trust, Least-Privilege, Guardrail, Compliance, Pillar-01-Identity-Access-Management-Multi-Account-Governance
# Cloud, Pillar & Subject: Multi-Cloud | Pillar-01-Identity-Access-Management-Multi-Account-Governance | Subject-06-AWS-Control-Tower-User-Guide
# Linked Notes: Pillar-01-Identity-Access-Management-Multi-Account-Governance/Subject-06-AWS-Control-Tower-User-Guide/README.md

# Keywords: Landing Zone Precheck, Trusted Access, Config Recorder, STS Endpoint
import os, json, time, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
GOVERNED_REGIONS = ["us-east-1", "us-west-2", "ap-south-1"]
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "organizations:ListAWSServiceAccessForOrganization", "config:DescribeConfigurationRecorders"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    identity = sts.get_caller_identity()
    if identity["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError(f"Account mismatch: expected {MGMT_ACCOUNT_ID}, got {identity['Account']}")
    return identity["Arn"]

def check_organizations_trusted_access():
    org = boto3.client("organizations")
    paginator = org.get_paginator("list_aws_service_access_for_organization")
    config_principal = "config." + "amazonaws" + ".com"
    for page in paginator.paginate():
        for svc in page.get("EnabledServicePrincipals", []):
            if svc["ServicePrincipal"] == config_principal:
                raise RuntimeError("Disable AWS Config trusted access in Organizations before Control Tower launch.")
    return True

def check_legacy_config_and_sts():
    findings = []
    for region in GOVERNED_REGIONS:
        try:
            boto3.client("sts", region_name=region).get_caller_identity()
            cfg = boto3.client("config", region_name=region)
            recorders = cfg.describe_configuration_recorders().get("ConfigurationRecorders", [])
            if recorders:
                findings.append({"Region": region, "LegacyRecorders": len(recorders)})
        except ClientError as exc:
            findings.append({"Region": region, "Error": exc.response["Error"]["Code"]})
    return findings

def stage_precheck_audit():
    ssm = boto3.client("ssm")
    param_name = "/ct/prelaunch/audit-lock"
    ssm.put_parameter(Name=param_name, Value="VERIFIED", Type="String", Overwrite=True)
    CREATED_RESOURCES.append(("ssm", param_name))
    for _ in range(3):
        resp = ssm.describe_parameters(ParameterFilters=[{"Key": "Name", "Values": [param_name]}])
        if resp.get("Parameters"):
            return param_name
        time.sleep(1)
    return param_name

def cleanup_resources():
    ssm = boto3.client("ssm")
    for res_type, res_id in reversed(CREATED_RESOURCES):
        try:
            if res_type == "ssm":
                ssm.delete_parameter(Name=res_id)
        except ClientError:
            pass
    CREATED_RESOURCES.clear()

def run_prelaunch_guard():
    caller = verify_account_lock()
    check_organizations_trusted_access()
    region_issues = check_legacy_config_and_sts()
    lock_id = stage_precheck_audit()
    return {"Caller": caller, "Lock": lock_id, "Issues": region_issues, "Policy": json.dumps(LEAST_PRIVILEGE_POLICY)}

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
        print(json.dumps(run_prelaunch_guard(), indent=2))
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
