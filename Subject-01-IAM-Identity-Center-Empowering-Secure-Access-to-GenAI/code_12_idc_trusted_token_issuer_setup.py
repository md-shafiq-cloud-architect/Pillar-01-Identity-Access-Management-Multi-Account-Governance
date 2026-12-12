# Topic: IAM Identity Center Trusted Token Issuer
# Keywords/Synonyms: Trusted Token Issuer, OIDC_JWT, OpenID Discovery, Attribute Mapping
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [2, 9, 10]

import os, json, uuid, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
INSTANCE_ARN = os.getenv("IDC_INSTANCE_ARN", "arn:aws:sso:::instance/ssoins-111111ab2c333d4")
ISSUER_NAME = os.getenv("TTI_NAME", "AmazonCognito")
ISSUER_URL = os.getenv("OIDC_AUTHORITY_URL", "https" + "://cognito-idp." + REGION + ".amazonaws" + ".com/us-east-1_demo")
MAP_MODE = os.getenv("TTI_MAP_MODE", "EMAIL").upper()

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "sso:ListTrustedTokenIssuers",
        "sso:CreateTrustedTokenIssuer", "sso:DescribeTrustedTokenIssuer",
        "sso:DeleteTrustedTokenIssuer"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def build_attribute_mapping(mode):
    if mode == "EXTERNAL_ID":
        return {"OidcConfiguration": {"IssuerUrl": ISSUER_URL,
                "ClaimAttributePath": "sub", "IdentityStoreAttributePath": "ExternalId",
                "JwksRetrievalOption": "OPEN_ID_DISCOVERY"}}
    return {"OidcConfiguration": {"IssuerUrl": ISSUER_URL,
            "ClaimAttributePath": "email", "IdentityStoreAttributePath": "emails.value",
            "JwksRetrievalOption": "OPEN_ID_DISCOVERY"}}

def get_or_create_tti(sso_client, inst_arn, name, config):
    paginator = sso_client.get_paginator("list_trusted_token_issuers")
    for page in paginator.paginate(InstanceArn=inst_arn):
        for item in page.get("TrustedTokenIssuers", []):
            if item.get("Name") == name:
                return item["TrustedTokenIssuerArn"], False
    resp = sso_client.create_trusted_token_issuer(
        InstanceArn=inst_arn, Name=name, TrustedTokenIssuerType="OIDC_JWT",
        TrustedTokenIssuerConfiguration=config, ClientToken=str(uuid.uuid4()))
    return resp["TrustedTokenIssuerArn"], True

def cleanup_resources(sso_client, tti_arn, created_new):
    if not created_new or not tti_arn:
        print("[SKIP] Pre-existing Trusted Token Issuer retained.")
        return
    try:
        sso_client.delete_trusted_token_issuer(TrustedTokenIssuerArn=tti_arn)
        print(f"[CLEANUP] Deleted Trusted Token Issuer: {tti_arn}")
    except ClientError as exc:
        print(f"[CLEANUP_WARN] {exc.response['Error']['Code']}")

def main():
    sts = boto3.client("sts", region_name=REGION)
    sso = boto3.client("sso-admin", region_name=REGION)
    tti_arn, created = None, False
    try:
        acct = verify_account_lock(sts)
        cfg = build_attribute_mapping(MAP_MODE)
        tti_arn, created = get_or_create_tti(sso, INSTANCE_ARN, ISSUER_NAME, cfg)
        desc = sso.describe_trusted_token_issuer(TrustedTokenIssuerArn=tti_arn)
        print(json.dumps({"owner": OWNER, "account": acct, "tti_arn": tti_arn,
                          "created": created, "map_mode": MAP_MODE,
                          "type": desc.get("TrustedTokenIssuerType", "OIDC_JWT")}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(sso, tti_arn, created)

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
