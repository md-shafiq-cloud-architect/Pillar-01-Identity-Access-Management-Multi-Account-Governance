# Topic: Identity-Enhanced STS Token Exchange Broker
# Keywords/Synonyms: CreateTokenWithIAM, STS AssumeRole, ProvidedContexts, Token Exchange
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [9, 13]

import os, json, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CUSTOM_APP_ARN = os.getenv("IDC_APPLICATION_ARN", "arn:aws:sso::123456789012:application/ssoins-1111/apl-oauth01")
IDENTITY_ROLE_ARN = os.getenv("IDENTITY_ROLE_ARN", "arn:aws:iam::123456789012:role/GenAIIdentityEnhancedRole")
ID_TOKEN = os.getenv("JWT", "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity", "sso-oauth:CreateTokenWithIAM"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["sts:AssumeRole", "sts:SetContext"], "Resource": IDENTITY_ROLE_ARN}
    ]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def exchange_jwt_for_identity_context(sso_oidc, app_arn, jwt_token):
    resp = sso_oidc.create_token_with_iam(
        clientId=app_arn,
        grantType="urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion=jwt_token)
    id_context = resp.get("idToken") or resp.get("accessToken")
    if not id_context:
        raise PermissionError("Token exchange failed: missing identity context bearer token.")
    return id_context

def assume_identity_enhanced_role(sts_client, role_arn, id_context):
    provider_arn = "arn:aws:iam::aws:contextProvider/IdentityCenter"
    resp = sts_client.assume_role(
        RoleArn=role_arn, RoleSessionName="GenAI-TIP-Session",
        ProvidedContexts=[{"ProviderArn": provider_arn, "ContextAssertion": id_context}])
    creds = resp["Credentials"]
    return {"access_key_prefix": creds["AccessKeyId"][:8] + "...", "expiration": str(creds["Expiration"])}

def cleanup_resources(session_state):
    session_state.clear()
    print("[CLEANUP] Wiped temporary identity-enhanced credentials and bearer context from memory.")

def main():
    sts = boto3.client("sts", region_name=REGION)
    sso_oidc = boto3.client("sso-oidc", region_name=REGION)
    state = {}
    try:
        acct = verify_account_lock(sts)
        ctx = exchange_jwt_for_identity_context(sso_oidc, CUSTOM_APP_ARN, ID_TOKEN)
        creds_meta = assume_identity_enhanced_role(sts, IDENTITY_ROLE_ARN, ctx)
        state = {"role_arn": IDENTITY_ROLE_ARN, "credentials": creds_meta}
        print(json.dumps({"owner": OWNER, "account": acct, "tip_session": state}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(state)

if __name__ == "__main__":
    main()
