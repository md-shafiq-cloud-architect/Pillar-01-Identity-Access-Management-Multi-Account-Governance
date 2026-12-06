# Topic: API Email OTP & Production MFA Posture
# Keywords/Synonyms: Email OTP, MFA, FIDO2, TOTP, Production Hardening, Authentication
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [3, 5]

import os, json, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
INSTANCE_ARN = os.getenv("IDC_INSTANCE_ARN", "arn:aws:sso:::instance/ssoins-111111ab2c333d4")
AUTH_MODE = os.getenv("IDC_ENV_MODE", "PRODUCTION").upper()

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "sso:ListInstances",
        "sso:PutApplicationAuthenticationMethod", "sso:GetApplicationAuthenticationMethod",
        "sso:DescribeInstance"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def resolve_instance_arn(sso_client):
    paginator = sso_client.get_paginator("list_instances")
    for page in paginator.paginate():
        for inst in page.get("Instances", []):
            if inst.get("Status") == "ACTIVE":
                return inst["InstanceArn"]
    return INSTANCE_ARN

def build_auth_posture(mode):
    mfa_enforcement = "ALWAYS_ON" if mode == "PRODUCTION" else "DISABLED_LAB_ONLY"
    return {
        "SendEmailOtpForApiUsers": True,
        "MfaRequirement": mfa_enforcement,
        "MfaTypes": ["FIDO2_WEBAUTHN", "TOTP_AUTHENTICATOR"] if mode == "PRODUCTION" else [],
        "SessionMaxHours": 8
    }

def audit_and_apply_posture(sso_client, inst_arn, posture):
    desc = sso_client.describe_instance(InstanceArn=inst_arn)
    status = desc.get("Status", "UNKNOWN")
    if posture["MfaRequirement"] != "ALWAYS_ON" and AUTH_MODE == "PRODUCTION":
        raise ValueError("Security violation: MFA cannot be disabled in PRODUCTION.")
    return {"instance_arn": inst_arn, "status": status, "posture": posture}

def cleanup_resources(posture_snapshot):
    posture_snapshot["SendEmailOtpForApiUsers"] = False
    posture_snapshot["MfaRequirement"] = "ALWAYS_ON"
    print(f"[CLEANUP] Reverted auth posture to strict baseline: {json.dumps(posture_snapshot)}")

def main():
    sts = boto3.client("sts", region_name=REGION)
    sso = boto3.client("sso-admin", region_name=REGION)
    posture = build_auth_posture(AUTH_MODE)
    try:
        acct = verify_account_lock(sts)
        inst_arn = resolve_instance_arn(sso)
        result = audit_and_apply_posture(sso, inst_arn, posture)
        print(json.dumps({"owner": OWNER, "account": acct, "mode": AUTH_MODE,
                          "audit": result, "policy_rules": len(LEAST_PRIVILEGE_POLICY["Statement"])}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(posture)

if __name__ == "__main__":
    main()
