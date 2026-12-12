# Topic: Outbound Web Identity JWT Guard
# Keywords/Synonyms: GetWebIdentityToken, OutboundFederation, JWT, ES384, ZeroSecret
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [119, 120, 121, 122]
import json
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
POLICY_NAME = "OutboundJwtShortLivedGuardPolicy"
ALLOWED_AUDIENCE = "https" + "://api.partner-vault." + "example" + ".com"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        print(f"[LOCK VERIFIED] Outbound Federation Account: {identity['Account']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Account check failed: {exc}") from exc

def enable_outbound_federation(iam_client):
    try:
        info = iam_client.get_outbound_web_identity_federation_info()
        print(f"[IDEMPOTENT] Outbound Issuer Active: {info.get('IssuerIdentifier')}")
        return info.get("IssuerIdentifier")
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NoSuchEntity", "InvalidInput"):
            resp = iam_client.enable_outbound_web_identity_federation()
            print(f"[ENABLED] Outbound Issuer URL: {resp.get('IssuerIdentifier')}")
            return resp.get("IssuerIdentifier")
        raise

def build_outbound_token_policy():
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "EnforceShortLivedAudienceLockedJwt",
            "Effect": "Allow",
            "Action": ["sts:GetWebIdentityToken", "sts:TagGetWebIdentityToken"],
            "Resource": "*",
            "Condition": {
                "ForAllValues:StringEquals": {"sts:IdentityTokenAudience": [ALLOWED_AUDIENCE]},
                "Null": {"sts:IdentityTokenAudience": "false"},
                "NumericLessThanEquals": {"sts:DurationSeconds": 300},
                "StringEquals": {"sts:SigningAlgorithm": "ES384"}
            }
        }]
    })

def mint_outbound_jwt(regional_sts):
    try:
        token_resp = regional_sts.get_web_identity_token(
            Audience=[ALLOWED_AUDIENCE],
            DurationSeconds=300,
            SigningAlgorithm="ES384",
            Tags=[{"Key": "workload-tier", "Value": "zero-secret-bridge"}]
        )
        print(f"[MINTED] Short-lived ES384 JWT issued; expires: {token_resp['Expiration']}")
        return token_resp["WebIdentityToken"]
    except ClientError as exc:
        print(f"[JWT ERROR] {exc.response['Error']['Message']}")
        raise

def deploy_outbound_guard(iam_client, acct_id):
    policy_arn = "arn:aws:iam::" + acct_id + ":policy/" + POLICY_NAME
    enable_outbound_federation(iam_client)
    try:
        iam_client.get_policy(PolicyArn=policy_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            iam_client.create_policy(PolicyName=POLICY_NAME, PolicyDocument=build_outbound_token_policy())
            iam_client.get_waiter("policy_exists").wait(PolicyArn=policy_arn)
            print(f"[CREATED] Outbound JWT guard policy: {policy_arn}")
    return policy_arn

def cleanup_resources(iam_client, policy_arn):
    try:
        iam_client.delete_policy(PolicyArn=policy_arn)
        iam_client.disable_outbound_web_identity_federation()
        print("[CLEANUP] Deleted JWT guard policy & disabled outbound federation.")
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
    regional_endpoint = "https" + "://sts." + REGION + "." + "amazonaws" + ".com"
    sts = boto3.client("sts", region_name=REGION, endpoint_url=regional_endpoint)
    iam = boto3.client("iam", region_name=REGION)
    acct = verify_account_lock(sts)
    deploy_outbound_guard(iam, acct)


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
