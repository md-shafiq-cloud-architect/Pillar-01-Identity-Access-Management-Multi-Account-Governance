# Topic: Trusted Identity Propagation Scope Binder
# Keywords/Synonyms: Trusted Identity Propagation, TIP, qbusiness:conversations:access
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [9, 11, 14]

import os, json, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CUSTOM_APP_ARN = os.getenv("IDC_APPLICATION_ARN", "arn:aws:sso::123456789012:application/ssoins-1111/apl-oauth01")
TARGET_PROVIDER = os.getenv("TRUSTED_PROVIDER_ARN", "arn:aws:sso::aws:applicationProvider/qbusiness")
ACCESS_SCOPE = os.getenv("TIP_ACCESS_SCOPE", "qbusiness:conversations:access")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "sso:PutApplicationAccessScope",
        "sso:GetApplicationAccessScope", "sso:ListApplicationAccessScopes",
        "sso:DeleteApplicationAccessScope"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def bind_trusted_q_application(sso_client, app_arn, scope, target_arn):
    sso_client.put_application_access_scope(
        ApplicationArn=app_arn, Scope=scope, AuthorizedTargets=[target_arn])
    return {"scope": scope, "authorized_targets": [target_arn], "propagation": "ENABLED"}

def verify_tip_binding(sso_client, app_arn, expected_scope):
    paginator = sso_client.get_paginator("list_application_access_scopes")
    for page in paginator.paginate(ApplicationArn=app_arn):
        for item in page.get("Scopes", []):
            if item.get("Scope") == expected_scope:
                return {"verified": True, "targets": item.get("AuthorizedTargets", [])}
    return {"verified": False, "targets": []}

def cleanup_resources(sso_client, app_arn, scope):
    try:
        sso_client.delete_application_access_scope(ApplicationArn=app_arn, Scope=scope)
        print(f"[CLEANUP] Removed TIP access scope {scope} from {app_arn}")
    except ClientError as exc:
        print(f"[CLEANUP_WARN] {exc.response['Error']['Code']}")

def main():
    sts = boto3.client("sts", region_name=REGION)
    sso = boto3.client("sso-admin", region_name=REGION)
    bound = False
    try:
        acct = verify_account_lock(sts)
        cfg = bind_trusted_q_application(sso, CUSTOM_APP_ARN, ACCESS_SCOPE, TARGET_PROVIDER)
        bound = True
        audit = verify_tip_binding(sso, CUSTOM_APP_ARN, ACCESS_SCOPE)
        print(json.dumps({"owner": OWNER, "account": acct, "app_arn": CUSTOM_APP_ARN,
                          "binding": cfg, "audit": audit}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if bound and os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(sso, CUSTOM_APP_ARN, ACCESS_SCOPE)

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
