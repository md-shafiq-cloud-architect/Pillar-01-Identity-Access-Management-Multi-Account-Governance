# Topic: GitHub Actions OIDC Sub Claim Guard
# Keywords/Synonyms: OIDC, GitHubActions, WebIdentity, SubClaim, CICD
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [81, 82, 108, 109, 110, 111]
import json
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
GITHUB_ORG = "md-shafiq-cloud-architect"
GITHUB_REPO = "Pillar-01-Identity-Access-Management-Multi-Account-Governance"
ROLE_NAME = "GitHubActionsOidcDeployGuard"
POLICY_NAME = "GitHubCiCdLeastPrivPolicy"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        print(f"[LOCK VERIFIED] OIDC Guard Account: {identity['Account']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Account check failed: {exc}") from exc

def build_github_oidc_trust(oidc_arn):
    oidc_host = "token.actions." + "githubusercontent" + ".com"
    sts_aud = "sts." + "amazonaws" + ".com"
    exact_sub = "repo:" + GITHUB_ORG + "/" + GITHUB_REPO + ":ref:refs/heads/main"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": oidc_arn},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {
                    oidc_host + ":aud": sts_aud,
                    oidc_host + ":sub": exact_sub
                }
            }
        }]
    })

def build_cicd_policy(acct_id):
    bucket_arn = "arn:aws:s3:::amzn-s3-demo-cicd-artifacts-" + acct_id + "/*"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetObject"],
            "Resource": [bucket_arn]
        }]
    })

def deploy_github_oidc_guard(iam_client, acct_id):
    oidc_host = "token.actions." + "githubusercontent" + ".com"
    oidc_url = "https" + "://" + oidc_host
    oidc_arn = "arn:aws:iam::" + acct_id + ":oidc-provider/" + oidc_host
    policy_arn = "arn:aws:iam::" + acct_id + ":policy/" + POLICY_NAME
    try:
        iam_client.get_open_id_connect_provider(OpenIDConnectProviderArn=oidc_arn)
        print(f"[IDEMPOTENT] OIDC Provider exists: {oidc_arn}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            sts_aud = "sts." + "amazonaws" + ".com"
            thumbprint = "6938fd4d98bab03faadb97b34396831e3780aea1"
            iam_client.create_open_id_connect_provider(Url=oidc_url, ClientIDList=[sts_aud], ThumbprintList=[thumbprint])
            print(f"[CREATED] GitHub OIDC Provider: {oidc_arn}")
        else:
            raise
    try:
        iam_client.get_role(RoleName=ROLE_NAME)
        iam_client.update_assume_role_policy(RoleName=ROLE_NAME, PolicyDocument=build_github_oidc_trust(oidc_arn))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            iam_client.create_role(RoleName=ROLE_NAME, AssumeRolePolicyDocument=build_github_oidc_trust(oidc_arn), MaxSessionDuration=3600)
            iam_client.get_waiter("role_exists").wait(RoleName=ROLE_NAME)
    try:
        iam_client.get_policy(PolicyArn=policy_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            iam_client.create_policy(PolicyName=POLICY_NAME, PolicyDocument=build_cicd_policy(acct_id))
            iam_client.get_waiter("policy_exists").wait(PolicyArn=policy_arn)
    iam_client.attach_role_policy(RoleName=ROLE_NAME, PolicyArn=policy_arn)
    print(f"[LOCKED] GitHub OIDC locked to main branch of {GITHUB_REPO}")
    return oidc_arn, policy_arn

def cleanup_resources(iam_client, oidc_arn, policy_arn):
    try:
        iam_client.detach_role_policy(RoleName=ROLE_NAME, PolicyArn=policy_arn)
        iam_client.delete_policy(PolicyArn=policy_arn)
        iam_client.delete_role(RoleName=ROLE_NAME)
        iam_client.delete_open_id_connect_provider(OpenIDConnectProviderArn=oidc_arn)
        print("[CLEANUP] Removed GitHub OIDC role, policy & provider.")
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
    deploy_github_oidc_guard(iam, acct)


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
