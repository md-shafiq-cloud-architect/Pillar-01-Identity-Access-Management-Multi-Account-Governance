# Topic: OAuth 2.0 Customer Managed Application
# Keywords/Synonyms: Customer Managed App, OAuth 2.0, Audience Claim, Portal Visibility
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [9, 11]

import os, json, uuid, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
INSTANCE_ARN = os.getenv("IDC_INSTANCE_ARN", "arn:aws:sso:::instance/ssoins-111111ab2c333d4")
APP_NAME = os.getenv("CUSTOM_OAUTH_APP_NAME", "GenAICustomPortalOAuthApp")
TTI_ARN = os.getenv("TTI_ARN", "arn:aws:sso::123456789012:trustedTokenIssuer/ssoins-1111/tti-01")
OIDC_AUD = os.getenv("OIDC_AUD_VALUE", "1example234567890clientid")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "sso:ListApplications", "sso:CreateApplication",
        "sso:PutApplicationAuthenticationMethod", "sso:DescribeApplication",
        "sso:DeleteApplication"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def get_or_create_custom_oauth_app(sso_client, inst_arn, name):
    for page in sso_client.get_paginator("list_applications").paginate(InstanceArn=inst_arn):
        for app in page.get("Applications", []):
            if app.get("Name") == name:
                return app["ApplicationArn"], False
    resp = sso_client.create_application(
        InstanceArn=inst_arn,
        ApplicationProviderArn="arn:aws:sso::aws:applicationProvider/custom",
        Name=name, Description="OAuth 2.0 Customer Managed App for GenAI TIP",
        PortalOptions={"Visibility": "DISABLED"},
        Status="ENABLED", ClientToken=str(uuid.uuid4()))
    return resp["ApplicationArn"], True

def bind_tti_and_audience(sso_client, app_arn, tti_arn, aud_claim):
    sso_client.put_application_authentication_method(
        ApplicationArn=app_arn, AuthenticationMethodType="IAM",
        AuthenticationMethod={"Iam": {"ActorPolicy": {
            "Version": "2012-10-17", "Statement": [{"Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{EXPECTED_ACCT}:root"},
            "Action": "sso-oauth:CreateTokenWithIAM", "Resource": app_arn}]}}})
    return {"tti_arn": tti_arn, "aud": aud_claim, "assignment_required": False, "portal_visible": False}

def cleanup_resources(sso_client, app_arn, created_new):
    if not created_new or not app_arn:
        print("[SKIP] Pre-existing OAuth custom application retained.")
        return
    try:
        sso_client.delete_application(ApplicationArn=app_arn)
        print(f"[CLEANUP] Deleted OAuth custom managed app: {app_arn}")
    except ClientError as exc:
        print(f"[CLEANUP_WARN] {exc.response['Error']['Code']}")

def main():
    sts = boto3.client("sts", region_name=REGION)
    sso = boto3.client("sso-admin", region_name=REGION)
    app_arn, created = None, False
    try:
        acct = verify_account_lock(sts)
        app_arn, created = get_or_create_custom_oauth_app(sso, INSTANCE_ARN, APP_NAME)
        auth_cfg = bind_tti_and_audience(sso, app_arn, TTI_ARN, OIDC_AUD)
        print(json.dumps({"owner": OWNER, "account": acct, "idc_application_arn": app_arn,
                          "created": created, "oauth_config": auth_cfg}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(sso, app_arn, created)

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
