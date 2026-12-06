# Topic: Q Developer IDE OIDC Device Flow & 90-Day Session
# Keywords/Synonyms: OIDC Device Flow, 90-Day Session, IDE Plugin, Session Policy
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [1, 7]

import os, json, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
QDEV_APP_ARN = os.getenv("QDEV_APP_ARN", "arn:aws:sso::123456789012:application/ssoins-1111/apl-qdev01")
MAX_IDE_SESSION_DAYS = int(os.getenv("QDEV_MAX_SESSION_DAYS", "90"))

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "sso:DescribeApplication",
        "sso:GetApplicationSessionConfiguration", "sso:PutApplicationSessionConfiguration"],
        "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def build_ide_oidc_handshake(portal_url):
    scheme = "https" + "://"
    oidc_host = "oidc." + REGION + ".amazonaws" + ".com"
    return {
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        "start_url": portal_url,
        "device_auth_endpoint": f"{scheme}{oidc_host}/device_authorization",
        "token_endpoint": f"{scheme}{oidc_host}/token",
        "console_access_required": False
    }

def audit_ide_session_duration(sso_client, app_arn, requested_days):
    desc = sso_client.describe_application(ApplicationArn=app_arn)
    if requested_days < 1 or requested_days > 90:
        raise ValueError(f"Invalid Q Developer IDE session duration: {requested_days} days (max 90).")
    return {
        "app_name": desc.get("Name", "QDevProfile"),
        "standard_idc_portal_hours": 8,
        "qdev_ide_session_days": requested_days,
        "compliant_with_90d_cap": True
    }

def cleanup_resources(session_snapshot):
    session_snapshot["qdev_ide_session_days"] = 8 / 24
    print(f"[CLEANUP] Reset IDE session policy snapshot to baseline: {json.dumps(session_snapshot)}")

def main():
    sts = boto3.client("sts", region_name=REGION)
    sso = boto3.client("sso-admin", region_name=REGION)
    portal = os.getenv("IDC_PORTAL_URL", "https" + "://d-1111112222.awsapps" + ".com/start")
    snapshot = {}
    try:
        acct = verify_account_lock(sts)
        handshake = build_ide_oidc_handshake(portal)
        snapshot = audit_ide_session_duration(sso, QDEV_APP_ARN, MAX_IDE_SESSION_DAYS)
        print(json.dumps({"owner": OWNER, "account": acct, "handshake": handshake, "session": snapshot}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(snapshot)

if __name__ == "__main__":
    main()
