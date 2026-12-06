# Topic: Amazon Q Developer Profile & IDC Binding
# Keywords/Synonyms: Amazon Q Developer, CodeWhisperer, IDE SSO, Workforce Profile
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [4, 7]

import os, json, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
INSTANCE_ARN = os.getenv("IDC_INSTANCE_ARN", "arn:aws:sso:::instance/ssoins-111111ab2c333d4")
PROFILE_NAME = os.getenv("QDEV_PROFILE_NAME", "QDevProfile-us-east-1-001")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "sso:ListApplications",
        "sso:CreateApplication", "sso:DeleteApplication",
        "sso:DescribeApplication"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def get_or_register_qdev_app(sso_client, inst_arn, name):
    paginator = sso_client.get_paginator("list_applications")
    for page in paginator.paginate(InstanceArn=inst_arn):
        for app in page.get("Applications", []):
            if app.get("Name") == name:
                return app["ApplicationArn"], False
    resp = sso_client.create_application(
        InstanceArn=inst_arn,
        ApplicationProviderArn="arn:aws:sso::aws:applicationProvider/codewhisperer",
        Name=name, Description="Amazon Q Developer IDE Profile",
        PortalOptions={"Visibility": "ENABLED", "SignInOptions": {"Origin": "IDENTITY_CENTER"}})
    return resp["ApplicationArn"], True

def inspect_qdev_profile(sso_client, app_arn):
    desc = sso_client.describe_application(ApplicationArn=app_arn)
    return {"name": desc.get("Name"), "status": desc.get("Status"),
            "provider": desc.get("ApplicationProviderArn")}

def cleanup_resources(sso_client, app_arn, created_new):
    if not created_new or not app_arn:
        print("[SKIP] Pre-existing Q Developer profile retained.")
        return
    try:
        sso_client.delete_application(ApplicationArn=app_arn)
        print(f"[CLEANUP] Deleted Q Developer application: {app_arn}")
    except ClientError as exc:
        print(f"[CLEANUP_WARN] {exc.response['Error']['Code']}")

def main():
    sts = boto3.client("sts", region_name=REGION)
    sso = boto3.client("sso-admin", region_name=REGION)
    app_arn, created = None, False
    try:
        acct = verify_account_lock(sts)
        app_arn, created = get_or_register_qdev_app(sso, INSTANCE_ARN, PROFILE_NAME)
        details = inspect_qdev_profile(sso, app_arn)
        print(json.dumps({"owner": OWNER, "account": acct, "app_arn": app_arn,
                          "created": created, "profile": details}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(sso, app_arn, created)

if __name__ == "__main__":
    main()
