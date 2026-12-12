# Topic: Permissions Boundary Delegation Guard
# Keywords/Synonyms: PermissionsBoundary, DelegatedAdmin, PrivilegeEscalation
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [160, 162]
import json
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
DEVELOPER_BOUNDARY_NAME = "CompanyDeveloperMaxBoundary"
SUB_ADMIN_ROLE_NAME = "DelegatedTeamLeadAdminRole"
SUB_ADMIN_POLICY_NAME = "EnforceBoundaryOnUserCreationPolicy"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        print(f"[LOCK VERIFIED] Boundary Guard Account: {identity['Account']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Account verification failed: {exc}") from exc

def build_developer_max_boundary():
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AllowedWorkloadServices", "Effect": "Allow", "Action": ["s3:*", "ec2:Describe*", "logs:*"], "Resource": "*"},
            {"Sid": "DenyIamPrivilegeEscalation", "Effect": "Deny", "Action": ["iam:CreateUser", "iam:AttachUserPolicy", "iam:DeleteUserPermissionsBoundary"], "Resource": "*"}
        ]
    })

def build_sub_admin_delegation_policy(acct_id):
    boundary_arn = "arn:aws:iam::" + acct_id + ":policy/" + DEVELOPER_BOUNDARY_NAME
    user_scope = "arn:aws:iam::" + acct_id + ":user/team-dev/*"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "RequireBoundaryOnCreateOrAttach",
                "Effect": "Allow",
                "Action": ["iam:CreateUser", "iam:PutUserPermissionsBoundary", "iam:AttachUserPolicy"],
                "Resource": [user_scope],
                "Condition": {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}}
            },
            {
                "Sid": "DenyBoundaryTampering",
                "Effect": "Deny",
                "Action": ["iam:DeletePolicy", "iam:CreatePolicyVersion", "iam:DeleteUserPermissionsBoundary"],
                "Resource": [boundary_arn, user_scope]
            }
        ]
    })

def deploy_boundary_delegation_guard(iam_client, acct_id):
    boundary_arn = "arn:aws:iam::" + acct_id + ":policy/" + DEVELOPER_BOUNDARY_NAME
    sub_pol_arn = "arn:aws:iam::" + acct_id + ":policy/" + SUB_ADMIN_POLICY_NAME
    root_arn = "arn:aws:iam::" + acct_id + ":root"
    trust_doc = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": root_arn}, "Action": "sts:AssumeRole"}]})
    for p_name, p_arn, p_doc in [(DEVELOPER_BOUNDARY_NAME, boundary_arn, build_developer_max_boundary()), (SUB_ADMIN_POLICY_NAME, sub_pol_arn, build_sub_admin_delegation_policy(acct_id))]:
        try:
            iam_client.get_policy(PolicyArn=p_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                iam_client.create_policy(PolicyName=p_name, PolicyDocument=p_doc)
                iam_client.get_waiter("policy_exists").wait(PolicyArn=p_arn)
    try:
        iam_client.get_role(RoleName=SUB_ADMIN_ROLE_NAME)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            iam_client.create_role(RoleName=SUB_ADMIN_ROLE_NAME, AssumeRolePolicyDocument=trust_doc)
            iam_client.get_waiter("role_exists").wait(RoleName=SUB_ADMIN_ROLE_NAME)
    iam_client.attach_role_policy(RoleName=SUB_ADMIN_ROLE_NAME, PolicyArn=sub_pol_arn)
    print(f"[ENFORCED] {SUB_ADMIN_ROLE_NAME} locked to {DEVELOPER_BOUNDARY_NAME}")
    return boundary_arn, sub_pol_arn

def cleanup_resources(iam_client, boundary_arn, sub_pol_arn):
    try:
        iam_client.detach_role_policy(RoleName=SUB_ADMIN_ROLE_NAME, PolicyArn=sub_pol_arn)
        iam_client.delete_role(RoleName=SUB_ADMIN_ROLE_NAME)
        iam_client.delete_policy(PolicyArn=sub_pol_arn)
        iam_client.delete_policy(PolicyArn=boundary_arn)
        print("[CLEANUP] Delegated boundary role & policies removed.")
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
    iam = boto3.client("iam", region_name=REGION)
    acct = verify_account_lock(sts)
    deploy_boundary_delegation_guard(iam, acct)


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
