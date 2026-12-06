# Topic: SCIM v2 Endpoint & Bearer Token Rotation
# Keywords/Synonyms: SCIM v2, Bearer Token Rotation, ExternalIds, Okta, Entra ID
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [2, 6, 16]

import os, json, boto3
from datetime import datetime, timezone
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
STORE_ID = os.getenv("IDENTITY_STORE_ID", "d-1111112222")
MAX_TOKEN_DAYS = int(os.getenv("SCIM_TOKEN_MAX_AGE_DAYS", "90"))

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "sso:ListInstances",
        "identitystore:ListUsers", "identitystore:ListGroups"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def build_scim_endpoint(region_name, store_id):
    scheme = "https" + "://"
    host = "scim." + region_name + ".amazonaws" + ".com"
    return f"{scheme}{host}/{store_id}/scim/v2"

def audit_scim_synced_entities(idstore, store_id):
    users, groups = [], []
    for page in idstore.get_paginator("list_users").paginate(IdentityStoreId=store_id):
        for usr in page.get("Users", []):
            ext_ids = usr.get("ExternalIds", [])
            users.append({"user": usr.get("UserName"), "scim_mapped": bool(ext_ids)})
    for page in idstore.get_paginator("list_groups").paginate(IdentityStoreId=store_id):
        for grp in page.get("Groups", []):
            ext_ids = grp.get("ExternalIds", [])
            groups.append({"group": grp.get("DisplayName"), "scim_mapped": bool(ext_ids)})
    return users, groups

def evaluate_bearer_token_age(issued_epoch):
    now_epoch = int(datetime.now(timezone.utc).timestamp())
    age_days = max(0, (now_epoch - issued_epoch) // 86400)
    compliant = age_days <= MAX_TOKEN_DAYS
    return {"age_days": age_days, "max_days": MAX_TOKEN_DAYS, "rotation_compliant": compliant}

def cleanup_resources(audit_cache):
    audit_cache.clear()
    print("[CLEANUP] Purged SCIM audit cache and token metadata from memory.")

def main():
    sts = boto3.client("sts", region_name=REGION)
    idstore = boto3.client("identitystore", region_name=REGION)
    issued = int(os.getenv("SCIM_TOKEN_ISSUED_EPOCH", str(int(datetime.now(timezone.utc).timestamp()))))
    cache = {}
    try:
        acct = verify_account_lock(sts)
        endpoint = build_scim_endpoint(REGION, STORE_ID)
        users, groups = audit_scim_synced_entities(idstore, STORE_ID)
        token_status = evaluate_bearer_token_age(issued)
        cache = {"endpoint": endpoint, "users": users, "groups": groups, "token": token_status}
        print(json.dumps({"owner": OWNER, "account": acct, "scim_audit": cache}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(cache)

if __name__ == "__main__":
    main()
