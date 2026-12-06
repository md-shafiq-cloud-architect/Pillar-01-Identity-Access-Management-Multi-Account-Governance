# Topic: CfCT Manifest v2 & Alfred Validator
# Keywords: 2021-03-15 Schema, alfred_ssm, Customizations for Control Tower
# Cloud, Pillar & Subject: AWS | Pillar-01 Multi-Account Governance | Subject-06 AWS Control Tower
# Linked Notes: Subject-06 -> Notes [8, 9, 10, 33]
import os, re, json, boto3
from botocore.exceptions import ClientError

MGMT_ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "111122223333")
ALFRED_PATTERN = re.compile(r"\$\{alfred_ssm_(/[^}]+)\}")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["ssm:GetParameter", "ssm:DescribeParameters"],
        "Resource": f"arn:aws:ssm:*:{MGMT_ACCOUNT_ID}:parameter/*"
    }]
}

def verify_account_lock():
    sts = boto3.client("sts")
    if sts.get_caller_identity()["Account"] != MGMT_ACCOUNT_ID:
        raise PermissionError("CfCT Manifest validator must run in the Management Account.")

def validate_cfct_v2_manifest(manifest_dict):
    if manifest_dict.get("version") != "2021-03-15":
        raise ValueError("CfCT Manifest must use version '2021-03-15' (2020-01-01 is End of Support).")
    ssm_refs = []
    for res in manifest_dict.get("resources", []):
        method = res.get("deploy_method")
        targets = res.get("deployment_targets", {})
        ous = targets.get("organizational_units", [])
        if method in ("scp", "rcp") and targets.get("accounts"):
            raise ValueError(f"Resource {res['name']}: SCP/RCP cannot target accounts directly, only OUs.")
        if "Root" in ous and len(ous) > 1:
            raise ValueError(f"Resource {res['name']}: 'Root' cannot be combined with other OUs.")
        raw_params = json.dumps(res.get("parameters", []))
        ssm_refs.extend(ALFRED_PATTERN.findall(raw_params))
    return {"SchemaVersion": "2021-03-15", "Valid": True, "AlfredSSMReferences": ssm_refs}

def verify_alfred_ssm_parameters(ssm_paths):
    ssm = boto3.client("ssm")
    missing = []
    for path in set(ssm_paths):
        try:
            ssm.get_parameter(Name=path)
        except ClientError:
            missing.append(path)
    return {"VerifiedPaths": list(set(ssm_paths) - set(missing)), "MissingSSMPaths": missing}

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
        sample_manifest = {
            "region": "us-east-1",
            "version": "2021-03-15",
            "enable_stack_set_deletion": True,
            "resources": [{"name": "core-vpc", "deploy_method": "stack_set", "deployment_targets": {"organizational_units": ["Workloads:Prod"]}, "parameters": [{"ParameterKey": "VpcId", "ParameterValue": "${alfred_ssm_/stack_1/vpc/id}"}]}]
        }
        print(json.dumps(validate_cfct_v2_manifest(sample_manifest), indent=2))
    finally:
        cleanup_resources()
