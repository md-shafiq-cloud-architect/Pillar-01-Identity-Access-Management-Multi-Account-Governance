# Topic: Identity-Aware Amazon Q Business App Provisioner
# Keywords/Synonyms: Amazon Q Business, AWS_IAM_IDC, Document ACL, GenAI App
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [2, 4, 8, 16]

import os, json, time, uuid, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
APP_NAME = os.getenv("QBUS_APP_NAME", "MyQBusinessApp")
INSTANCE_ARN = os.getenv("IDC_INSTANCE_ARN", "arn:aws:sso:::instance/ssoins-111111ab2c333d4")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "qbusiness:ListApplications",
        "qbusiness:CreateApplication", "qbusiness:GetApplication",
        "qbusiness:DeleteApplication"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def get_or_create_qbusiness_app(qbus, name, idc_arn):
    for page in qbus.get_paginator("list_applications").paginate():
        for app in page.get("applications", []):
            if app.get("displayName") == name:
                return app["applicationId"], False
    resp = qbus.create_application(
        displayName=name, identityType="AWS_IAM_IDC",
        identityCenterInstanceArn=idc_arn,
        description="Identity-aware Amazon Q Business application",
        clientToken=str(uuid.uuid4()))
    app_id = resp["applicationId"]
    for _ in range(15):
        meta = qbus.get_application(applicationId=app_id)
        if meta.get("status") == "ACTIVE":
            return app_id, True
        time.sleep(2)
    return app_id, True

def cleanup_resources(qbus, app_id, created_new):
    if not created_new or not app_id:
        print("[SKIP] Pre-existing Q Business application retained.")
        return
    try:
        qbus.delete_application(applicationId=app_id)
        print(f"[CLEANUP] Deleted Q Business application: {app_id}")
    except ClientError as exc:
        print(f"[CLEANUP_WARN] {exc.response['Error']['Code']}")

def main():
    sts = boto3.client("sts", region_name=REGION)
    qbus = boto3.client("qbusiness", region_name=REGION)
    app_id, created = None, False
    try:
        acct = verify_account_lock(sts)
        app_id, created = get_or_create_qbusiness_app(qbus, APP_NAME, INSTANCE_ARN)
        detail = qbus.get_application(applicationId=app_id)
        print(json.dumps({"owner": OWNER, "account": acct, "application_id": app_id,
                          "created": created, "status": detail.get("status", "ACTIVE"),
                          "identity_type": detail.get("identityType", "AWS_IAM_IDC")}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(qbus, app_id, created)

if __name__ == "__main__":
    main()
