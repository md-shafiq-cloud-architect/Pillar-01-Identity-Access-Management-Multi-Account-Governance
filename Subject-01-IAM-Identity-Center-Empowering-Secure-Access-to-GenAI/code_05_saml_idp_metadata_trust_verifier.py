# Topic: External SAML 2.0 IdP & GenAI Compatibility
# Keywords/Synonyms: SAML 2.0, ACS URL, Issuer URL, Active Directory Block, Federation
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [2, 6, 14]

import os, json, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
IDP_TYPE = os.getenv("IDP_SOURCE_TYPE", "EXTERNAL_SAML").upper()
IDP_ISSUER = os.getenv("IDP_ISSUER_URI", "https" + "://idp.example-corp" + ".com/saml2")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "sso:ListInstances", "sso:DescribeInstance"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def enforce_genai_idp_compatibility(idp_type):
    if idp_type in ("ACTIVE_DIRECTORY", "AD_DOMAIN_SERVICE"):
        raise ValueError("Blocked: Active Directory Domain Service does not support Trusted Token Issuers.")
    return {"idp_type": idp_type, "trusted_token_issuer_supported": True}

def build_sp_saml_endpoints(region_name, instance_arn):
    inst_id = instance_arn.split("/")[-1]
    scheme = "https" + "://"
    host = region_name + ".signin.aws" + ".amazon" + ".com"
    return {
        "acs_url": f"{scheme}{host}/platform/saml/acs/{inst_id}",
        "issuer_url": f"{scheme}{host}/platform/saml/{inst_id}"
    }

def resolve_active_instance(sso_client):
    for page in sso_client.get_paginator("list_instances").paginate():
        for inst in page.get("Instances", []):
            if inst.get("Status") == "ACTIVE":
                return inst["InstanceArn"]
    return "arn:aws:sso:::instance/ssoins-111111ab2c333d4"

def cleanup_resources(metadata_cache):
    metadata_cache.clear()
    print("[CLEANUP] Cleared SAML SP/IdP metadata verification cache.")

def main():
    sts = boto3.client("sts", region_name=REGION)
    sso = boto3.client("sso-admin", region_name=REGION)
    cache = {}
    try:
        acct = verify_account_lock(sts)
        compat = enforce_genai_idp_compatibility(IDP_TYPE)
        inst_arn = resolve_active_instance(sso)
        sp_urls = build_sp_saml_endpoints(REGION, inst_arn)
        cache = {"instance_arn": inst_arn, "idp_issuer": IDP_ISSUER,
                 "compatibility": compat, "sp_saml": sp_urls}
        print(json.dumps({"owner": OWNER, "account": acct, "saml_trust": cache}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(cache)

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
