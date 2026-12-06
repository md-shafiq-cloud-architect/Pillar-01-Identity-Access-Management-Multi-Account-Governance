# Topic: Bootstrap & Identity-Enhanced Role Pair Stack
# Keywords/Synonyms: CDK AssetsStack, BootstrapRole, IdentityEnhancedRole, sts:SetContext
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [9, 13]

import os, json, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
BOOTSTRAP_ROLE = os.getenv("BOOTSTRAP_ROLE_NAME", "GenAIBootstrapRole")
IDENTITY_ROLE = os.getenv("IDENTITY_ROLE_NAME", "GenAIIdentityEnhancedRole")
CUSTOM_APP_ARN = os.getenv("IDC_APPLICATION_ARN", "arn:aws:sso::123456789012:application/ssoins-1111/apl-oauth01")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "iam:GetRole", "iam:CreateRole",
        "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:DeleteRole"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def ensure_role(iam_client, role_name, trust_doc, inline_name, inline_doc):
    created = False
    try:
        arn = iam_client.get_role(RoleName=role_name)["Role"]["Arn"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
        arn = iam_client.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust_doc))["Role"]["Arn"]
        created = True
    iam_client.put_role_policy(RoleName=role_name, PolicyName=inline_name, PolicyDocument=json.dumps(inline_doc))
    return arn, created

def provision_tip_role_pair(iam_client, acct):
    boot_trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
                  "Principal": {"AWS": f"arn:aws:iam::{acct}:root"}, "Action": "sts:AssumeRole"}]}
    boot_perm = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
                 "Action": ["sso-oauth:CreateTokenWithIAM", "sts:AssumeRole", "sts:SetContext"],
                 "Resource": [CUSTOM_APP_ARN, f"arn:aws:iam::{acct}:role/{IDENTITY_ROLE}"]}]}
    b_arn, b_new = ensure_role(iam_client, BOOTSTRAP_ROLE, boot_trust, "BootstrapTipExchange", boot_perm)
    id_trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
                "Principal": {"AWS": b_arn}, "Action": ["sts:AssumeRole", "sts:SetContext"]}]}
    id_perm = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
               "Action": ["qbusiness:ChatSync", "qbusiness:ListConversations"], "Resource": "*"}]}
    i_arn, i_new = ensure_role(iam_client, IDENTITY_ROLE, id_trust, "QBusinessChatAccess", id_perm)
    return {"bootstrap_arn": b_arn, "boot_new": b_new, "identity_arn": i_arn, "id_new": i_new}

def cleanup_resources(iam_client, state):
    for key, rname, pname in [("id_new", IDENTITY_ROLE, "QBusinessChatAccess"),
                              ("boot_new", BOOTSTRAP_ROLE, "BootstrapTipExchange")]:
        if state.get(key):
            iam_client.delete_role_policy(RoleName=rname, PolicyName=pname)
            iam_client.delete_role(RoleName=rname)
    print("[CLEANUP] Reversed IdentityEnhancedRole and BootstrapRole.")

def main():
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    state = {}
    try:
        acct = verify_account_lock(sts)
        state = provision_tip_role_pair(iam, acct)
        print(json.dumps({"owner": OWNER, "account": acct, "roles": state}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(iam, state)

if __name__ == "__main__":
    main()
