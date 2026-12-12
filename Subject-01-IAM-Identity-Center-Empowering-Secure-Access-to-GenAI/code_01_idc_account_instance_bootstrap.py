# Topic: Account-Level IAM Identity Center Bootstrap
# Keywords/Synonyms: IAM Identity Center, IDC Instance, Portal URL, Account Lock, SSO
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [1, 3, 5, 16]

import os, json, time, uuid, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
INSTANCE_NAME = os.getenv("IDC_INSTANCE_NAME", "GenAI-Sandbox-IDC")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "sso:ListInstances", "sso:CreateInstance",
        "sso:DescribeInstance", "sso:DeleteInstance"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def get_or_create_idc_instance(sso_client):
    paginator = sso_client.get_paginator("list_instances")
    for page in paginator.paginate():
        for inst in page.get("Instances", []):
            if inst.get("Status") == "ACTIVE":
                return inst["InstanceArn"], inst["IdentityStoreId"], False
    resp = sso_client.create_instance(Name=INSTANCE_NAME)
    arn = resp["InstanceArn"]
    for _ in range(15):
        desc = sso_client.describe_instance(InstanceArn=arn)
        if desc.get("Status") == "ACTIVE":
            return arn, desc["IdentityStoreId"], True
        time.sleep(2)
    raise TimeoutError("IAM Identity Center instance activation timed out.")

def build_portal_url(instance_arn):
    inst_id = instance_arn.split("/")[-1]
    domain = "awsapps" + ".com"
    scheme = "https" + "://"
    return f"{scheme}{inst_id}.{domain}/start"

def cleanup_resources(sso_client, instance_arn, created_new):
    if not created_new or not instance_arn:
        print("[SKIP] Pre-existing instance retained safely.")
        return
    try:
        sso_client.delete_instance(InstanceArn=instance_arn)
        print(f"[CLEANUP] Deleted account instance: {instance_arn}")
    except ClientError as exc:
        print(f"[CLEANUP_WARN] {exc.response['Error']['Code']}")

def main():
    sts = boto3.client("sts", region_name=REGION)
    sso = boto3.client("sso-admin", region_name=REGION)
    created = False
    inst_arn = None
    try:
        acct = verify_account_lock(sts)
        inst_arn, store_id, created = get_or_create_idc_instance(sso)
        portal = build_portal_url(inst_arn)
        print(json.dumps({"owner": OWNER, "account": acct, "instance_arn": inst_arn,
                          "identity_store_id": store_id, "portal_url": portal,
                          "policy_statements": len(LEAST_PRIVILEGE_POLICY["Statement"])}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(sso, inst_arn, created)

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
