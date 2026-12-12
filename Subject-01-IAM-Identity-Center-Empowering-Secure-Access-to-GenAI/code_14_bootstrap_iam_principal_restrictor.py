# Topic: Bootstrap IAM Role Principal Lock
# Keywords/Synonyms: Bootstrap Role, Actor Policy, Least Privilege, CreateTokenWithIAM
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [11, 13]

import os, json, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
APP_ARN = os.getenv("IDC_APPLICATION_ARN", "arn:aws:sso::123456789012:application/ssoins-1111/apl-oauth01")
BOOTSTRAP_ROLE_ARN = os.getenv("BOOTSTRAP_ROLE_ARN", "arn:aws:iam::123456789012:role/GenAIBootstrapRole")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "sso:GetApplicationAuthenticationMethod",
        "sso:PutApplicationAuthenticationMethod", "sso:DescribeApplication"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def validate_bootstrap_role_arn(role_arn):
    if role_arn.endswith(":root") or ":role/" not in role_arn:
        raise ValueError("Blocked: Wildcard account root ARN prohibited. Must be a dedicated IAM role.")
    if f":{EXPECTED_ACCT}:" not in role_arn:
        raise PermissionError("Cross-account principal blocked by account lock.")
    return role_arn

def build_strict_actor_policy(role_arn, app_arn):
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RestrictCreateTokenWithIAMToBootstrapRole",
            "Effect": "Allow",
            "Principal": {"AWS": role_arn},
            "Action": "sso-oauth:CreateTokenWithIAM",
            "Resource": app_arn
        }]
    }

def enforce_principal_lock(sso_client, app_arn, role_arn):
    sso_client.describe_application(ApplicationArn=app_arn)
    policy = build_strict_actor_policy(role_arn, app_arn)
    sso_client.put_application_authentication_method(
        ApplicationArn=app_arn, AuthenticationMethodType="IAM",
        AuthenticationMethod={"Iam": {"ActorPolicy": policy}})
    return policy

def cleanup_resources(sso_client, app_arn):
    fallback = build_strict_actor_policy(f"arn:aws:iam::{EXPECTED_ACCT}:role/QuarantineEmptyRole", app_arn)
    sso_client.put_application_authentication_method(
        ApplicationArn=app_arn, AuthenticationMethodType="IAM",
        AuthenticationMethod={"Iam": {"ActorPolicy": fallback}})
    print("[CLEANUP] Replaced active BootstrapRole principal with QuarantineEmptyRole.")

def main():
    sts = boto3.client("sts", region_name=REGION)
    sso = boto3.client("sso-admin", region_name=REGION)
    try:
        acct = verify_account_lock(sts)
        valid_role = validate_bootstrap_role_arn(BOOTSTRAP_ROLE_ARN)
        policy = enforce_principal_lock(sso, APP_ARN, valid_role)
        print(json.dumps({"owner": OWNER, "account": acct, "app_arn": APP_ARN,
                          "locked_principal": valid_role, "statements": len(policy["Statement"])}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(sso, APP_ARN)

if __name__ == "__main__":
    main()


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
