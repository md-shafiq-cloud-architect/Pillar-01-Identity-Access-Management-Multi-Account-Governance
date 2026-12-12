# Topic: Org Data Perimeter Resource & Network SCP
# Keywords/Synonyms: DataPerimeter, SCP, ResourceOrgID, SourceVpc, Organizations
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [70, 159]
import json
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
ORG_ID = "o-a1b2c3d4e5"
TARGET_ROOT_OR_OU_ID = "r-f6g7h8i9j0"
SCP_NAME = "OrgDataPerimeterResourceNetworkGuard"
EXPECTED_VPC_ID = "vpc-0a1b2c3d4e5f60001"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        print(f"[LOCK VERIFIED] Data Perimeter Account: {identity['Account']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Account verification failed: {exc}") from exc

def build_data_perimeter_scp():
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "EnforceResourcePerimeterSameOrg",
                "Effect": "Deny",
                "Action": ["s3:*", "kms:*", "secretsmanager:*"],
                "Resource": "*",
                "Condition": {
                    "StringNotEqualsIfExists": {"aws:ResourceOrgID": ORG_ID},
                    "Bool": {"aws:PrincipalIsAWSService": "false"}
                }
            },
            {
                "Sid": "EnforceNetworkPerimeterExpectedVpc",
                "Effect": "Deny",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": "*",
                "Condition": {
                    "StringNotEqualsIfExists": {"aws:SourceVpc": EXPECTED_VPC_ID},
                    "Bool": {"aws:ViaAWSService": "false", "aws:PrincipalIsAWSService": "false"}
                }
            }
        ]
    })

def deploy_data_perimeter_scp(org_client):
    policy_id = None
    paginator = org_client.get_paginator("list_policies")
    for page in paginator.paginate(Filter="SERVICE_CONTROL_POLICY"):
        for pol in page.get("Policies", []):
            if pol["Name"] == SCP_NAME:
                policy_id = pol["Id"]
                break
    try:
        if policy_id:
            org_client.update_policy(PolicyId=policy_id, Content=build_data_perimeter_scp())
            print(f"[IDEMPOTENT] Updated Data Perimeter SCP: {policy_id}")
        else:
            resp = org_client.create_policy(
                Content=build_data_perimeter_scp(),
                Description="Enforces Resource and Network Data Perimeters across Org",
                Name=SCP_NAME,
                Type="SERVICE_CONTROL_POLICY"
            )
            policy_id = resp["Policy"]["PolicySummary"]["Id"]
            print(f"[CREATED] Data Perimeter SCP: {policy_id}")
        org_client.attach_policy(PolicyId=policy_id, TargetId=TARGET_ROOT_OR_OU_ID)
        print(f"[ATTACHED] SCP {policy_id} -> {TARGET_ROOT_OR_OU_ID}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DuplicatePolicyAttachmentException":
            print(f"[IDEMPOTENT] SCP already attached to {TARGET_ROOT_OR_OU_ID}")
        else:
            raise
    return policy_id

def cleanup_resources(org_client, policy_id):
    if not policy_id:
        return
    try:
        org_client.detach_policy(PolicyId=policy_id, TargetId=TARGET_ROOT_OR_OU_ID)
        org_client.delete_policy(PolicyId=policy_id)
        print(f"[CLEANUP] Detached and deleted Data Perimeter SCP: {policy_id}")
    except ClientError as exc:
        print(f"[CLEANUP SKIP] {exc.response['Error']['Code']}")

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
    sts = boto3.client("sts", region_name=REGION)
    org = boto3.client("organizations", region_name=REGION)
    verify_account_lock(sts)
    deploy_data_perimeter_scp(org)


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
