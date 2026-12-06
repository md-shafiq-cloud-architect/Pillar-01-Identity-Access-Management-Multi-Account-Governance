# Topic: Identity Store User & Group Provisioning
# Keywords/Synonyms: Identity Store, Qusers Group, User Provisioning, Group Membership
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [4, 6]

import os, json, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
STORE_ID = os.getenv("IDENTITY_STORE_ID", "d-1111112222")
GROUP_NAME = os.getenv("Q_GROUP_NAME", "Qusers")
USER_EMAIL = os.getenv("Q_USER_EMAIL", "qbuilder@example-corp.org")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "identitystore:ListGroups", "identitystore:CreateGroup",
        "identitystore:ListUsers", "identitystore:CreateUser",
        "identitystore:CreateGroupMembership", "identitystore:DeleteGroupMembership",
        "identitystore:DeleteUser", "identitystore:DeleteGroup"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def get_or_create_group(idstore, store_id, name):
    for page in idstore.get_paginator("list_groups").paginate(IdentityStoreId=store_id):
        for grp in page.get("Groups", []):
            if grp["DisplayName"] == name:
                return grp["GroupId"], False
    resp = idstore.create_group(IdentityStoreId=store_id, DisplayName=name,
                                Description="Users that will access Q applications")
    return resp["GroupId"], True

def get_or_create_user(idstore, store_id, email):
    for page in idstore.get_paginator("list_users").paginate(IdentityStoreId=store_id):
        for usr in page.get("Users", []):
            if usr.get("UserName") == email:
                return usr["UserId"], False
    resp = idstore.create_user(
        IdentityStoreId=store_id, UserName=email, DisplayName="GenAI Builder",
        Name={"GivenName": "GenAI", "FamilyName": "Builder"},
        Emails=[{"Value": email, "Type": "Work", "Primary": True}])
    return resp["UserId"], True

def ensure_membership(idstore, store_id, group_id, user_id):
    try:
        resp = idstore.create_group_membership(
            IdentityStoreId=store_id, GroupId=group_id, MemberId={"UserId": user_id})
        return resp["MembershipId"], True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConflictException":
            return "EXISTING_MEMBERSHIP", False
        raise

def cleanup_resources(idstore, store_id, state):
    if state.get("mem_created") and state.get("mem_id") != "EXISTING_MEMBERSHIP":
        idstore.delete_group_membership(IdentityStoreId=store_id, MembershipId=state["mem_id"])
    if state.get("user_created"):
        idstore.delete_user(IdentityStoreId=store_id, UserId=state["user_id"])
    if state.get("group_created"):
        idstore.delete_group(IdentityStoreId=store_id, GroupId=state["group_id"])
    print("[CLEANUP] Reversed IdentityStore membership, user, and group.")

def main():
    sts = boto3.client("sts", region_name=REGION)
    idstore = boto3.client("identitystore", region_name=REGION)
    state = {}
    try:
        acct = verify_account_lock(sts)
        gid, g_new = get_or_create_group(idstore, STORE_ID, GROUP_NAME)
        uid, u_new = get_or_create_user(idstore, STORE_ID, USER_EMAIL)
        mid, m_new = ensure_membership(idstore, STORE_ID, gid, uid)
        state = {"group_id": gid, "group_created": g_new, "user_id": uid,
                 "user_created": u_new, "mem_id": mid, "mem_created": m_new}
        print(json.dumps({"owner": OWNER, "account": acct, "store": STORE_ID, "state": state}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(idstore, STORE_ID, state)

if __name__ == "__main__":
    main()
