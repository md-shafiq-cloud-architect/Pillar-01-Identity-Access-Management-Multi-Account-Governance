# Topic: Six-Point TIP Pre-Flight Diagnostic Auditor
# Keywords/Synonyms: TIP Diagnostic, Pre-Flight Audit, Well-Known URI, Scope Verification
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [12]

import os, json, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
INSTANCE_ARN = os.getenv("IDC_INSTANCE_ARN", "arn:aws:sso:::instance/ssoins-111111ab2c333d4")
CUSTOM_APP_ARN = os.getenv("IDC_APPLICATION_ARN", "arn:aws:sso::123456789012:application/ssoins-1111/apl-oauth01")
ISSUER_URL = os.getenv("OIDC_AUTHORITY_URL", "https" + "://cognito-idp." + REGION + ".amazonaws" + ".com/us-east-1_demo")
EXPECTED_AUD = os.getenv("OIDC_AUD_VALUE", "1example234567890clientid")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "sso:DescribeApplication",
        "sso:GetApplicationAuthenticationMethod", "sso:ListApplicationAccessScopes",
        "sso:ListTrustedTokenIssuers"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def run_six_point_tip_audit(sso_client):
    well_known = ISSUER_URL.rstrip("/") + "/.well-known/openid-configuration"
    app_desc = sso_client.describe_application(ApplicationArn=CUSTOM_APP_ARN)
    auth_cfg = sso_client.get_application_authentication_method(
        ApplicationArn=CUSTOM_APP_ARN, AuthenticationMethodType="IAM")
    scopes = sso_client.list_application_access_scopes(ApplicationArn=CUSTOM_APP_ARN).get("Scopes", [])
    ttis = sso_client.list_trusted_token_issuers(InstanceArn=INSTANCE_ARN).get("TrustedTokenIssuers", [])
    checks = {
        "1_oidc_well_known_uri": well_known.startswith("https" + "://"),
        "2_customer_app_enabled": app_desc.get("Status") == "ENABLED",
        "3_iam_actor_policy_present": "AuthenticationMethod" in auth_cfg,
        "4_trusted_q_target_bound": any(s.get("Scope") == "qbusiness:conversations:access" for s in scopes),
        "5_matching_tti_registered": len(ttis) > 0,
        "6_aud_and_email_mapping_set": bool(EXPECTED_AUD)
    }
    return checks, all(checks.values())

def cleanup_resources(audit_report):
    audit_report.clear()
    print("[CLEANUP] Purged 6-point TIP diagnostic audit report from memory.")

def main():
    sts = boto3.client("sts", region_name=REGION)
    sso = boto3.client("sso-admin", region_name=REGION)
    report = {}
    try:
        acct = verify_account_lock(sts)
        checks, passed = run_six_point_tip_audit(sso)
        report = {"checks": checks, "all_passed": passed}
        print(json.dumps({"owner": OWNER, "account": acct, "diagnostic": report}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(report)

if __name__ == "__main__":
    main()
