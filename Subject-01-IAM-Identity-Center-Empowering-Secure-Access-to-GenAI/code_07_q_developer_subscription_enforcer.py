# Topic: Amazon Q Developer Pro Group Subscription
# Keywords/Synonyms: Q Developer Pro, Subscription Assignment, AccessDeniedException, Qusers
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [7]

import os, json, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
QDEV_APP_ARN = os.getenv("QDEV_APP_ARN", "arn:aws:sso::123456789012:application/ssoins-1111/apl-qdev01")
TARGET_GROUP_ID = os.getenv("Q_GROUP_ID", "90671111-2222-3333-4444-555566667777")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "sso:ListApplicationAssignments",
        "sso:CreateApplicationAssignment", "sso:DeleteApplicationAssignment"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def is_group_assigned(sso_client, app_arn, group_id):
    paginator = sso_client.get_paginator("list_application_assignments")
    for page in paginator.paginate(ApplicationArn=app_arn):
        for item in page.get("ApplicationAssignments", []):
            if item.get("PrincipalId") == group_id and item.get("PrincipalType") == "GROUP":
                return True
    return False

def assign_qdev_subscription(sso_client, app_arn, group_id):
    if is_group_assigned(sso_client, app_arn, group_id):
        return False
    sso_client.create_application_assignment(
        ApplicationArn=app_arn, PrincipalId=group_id, PrincipalType="GROUP")
    return True

def verify_no_access_denied(sso_client, app_arn, group_id):
    if not is_group_assigned(sso_client, app_arn, group_id):
        raise PermissionError("AccessDeniedException guard: Qusers group lacks Q Developer Pro license.")
    return {"subscription_status": "ACTIVE", "principal_type": "GROUP", "principal_id": group_id}

def cleanup_resources(sso_client, app_arn, group_id, created_new):
    if not created_new:
        print("[SKIP] Pre-existing Q Developer subscription retained.")
        return
    try:
        sso_client.delete_application_assignment(
            ApplicationArn=app_arn, PrincipalId=group_id, PrincipalType="GROUP")
        print(f"[CLEANUP] Removed Q Developer subscription for group: {group_id}")
    except ClientError as exc:
        print(f"[CLEANUP_WARN] {exc.response['Error']['Code']}")

def main():
    sts = boto3.client("sts", region_name=REGION)
    sso = boto3.client("sso-admin", region_name=REGION)
    created = False
    try:
        acct = verify_account_lock(sts)
        created = assign_qdev_subscription(sso, QDEV_APP_ARN, TARGET_GROUP_ID)
        status = verify_no_access_denied(sso, QDEV_APP_ARN, TARGET_GROUP_ID)
        print(json.dumps({"owner": OWNER, "account": acct, "app_arn": QDEV_APP_ARN,
                          "newly_assigned": created, "verification": status}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(sso, QDEV_APP_ARN, TARGET_GROUP_ID, created)

if __name__ == "__main__":
    main()
