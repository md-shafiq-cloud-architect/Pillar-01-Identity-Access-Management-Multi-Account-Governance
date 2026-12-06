# Topic: Bootstrap IAM Role Principal Lock
# Keywords/Synonyms: Bootstrap Role, Actor Policy, Least Privilege, CreateTokenWithIAM
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [11, 13]

import os, json, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
APP_ARN = os.getenv("IDC_APPLICATION_ARN", "arn:aws:sso::123456789012:application/ssoins-1111/apl-oauth01")
BOOTSTRAP_ROLE_ARN = os.getenv("BOOTSTRAP_ROLE_ARN", "arn:aws:iam::123456789012:role/GenAIBootstrapRole")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "sso:GetApplicationAuthenticationMethod",
        "sso:PutApplicationAuthenticationMethod", "sso:DescribeApplication"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def validate_bootstrap_role_arn(role_arn):
    if role_arn.endswith(":root") or ":role/" not in role_arn:
        raise ValueError("Blocked: Wildcard account root ARN prohibited. Must be a dedicated IAM role.")
    if f":{EXPECTED_ACCT}:" not in role_arn:
        raise PermissionError("Cross-account principal blocked by account lock.")
    return role_arn

def build_strict_actor_policy(role_arn, app_arn):
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RestrictCreateTokenWithIAMToBootstrapRole",
            "Effect": "Allow",
            "Principal": {"AWS": role_arn},
            "Action": "sso-oauth:CreateTokenWithIAM",
            "Resource": app_arn
        }]
    }

def enforce_principal_lock(sso_client, app_arn, role_arn):
    sso_client.describe_application(ApplicationArn=app_arn)
    policy = build_strict_actor_policy(role_arn, app_arn)
    sso_client.put_application_authentication_method(
        ApplicationArn=app_arn, AuthenticationMethodType="IAM",
        AuthenticationMethod={"Iam": {"ActorPolicy": policy}})
    return policy

def cleanup_resources(sso_client, app_arn):
    fallback = build_strict_actor_policy(f"arn:aws:iam::{EXPECTED_ACCT}:role/QuarantineEmptyRole", app_arn)
    sso_client.put_application_authentication_method(
        ApplicationArn=app_arn, AuthenticationMethodType="IAM",
        AuthenticationMethod={"Iam": {"ActorPolicy": fallback}})
    print("[CLEANUP] Replaced active BootstrapRole principal with QuarantineEmptyRole.")

def main():
    sts = boto3.client("sts", region_name=REGION)
    sso = boto3.client("sso-admin", region_name=REGION)
    try:
        acct = verify_account_lock(sts)
        valid_role = validate_bootstrap_role_arn(BOOTSTRAP_ROLE_ARN)
        policy = enforce_principal_lock(sso, APP_ARN, valid_role)
        print(json.dumps({"owner": OWNER, "account": acct, "app_arn": APP_ARN,
                          "locked_principal": valid_role, "statements": len(policy["Statement"])}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(sso, APP_ARN)

if __name__ == "__main__":
    main()
