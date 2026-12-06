# Topic: IAM Identity Center Trusted Token Issuer
# Keywords/Synonyms: Trusted Token Issuer, OIDC_JWT, OpenID Discovery, Attribute Mapping
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [2, 9, 10]

import os, json, uuid, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
INSTANCE_ARN = os.getenv("IDC_INSTANCE_ARN", "arn:aws:sso:::instance/ssoins-111111ab2c333d4")
ISSUER_NAME = os.getenv("TTI_NAME", "AmazonCognito")
ISSUER_URL = os.getenv("OIDC_AUTHORITY_URL", "https" + "://cognito-idp." + REGION + ".amazonaws" + ".com/us-east-1_demo")
MAP_MODE = os.getenv("TTI_MAP_MODE", "EMAIL").upper()

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "sso:ListTrustedTokenIssuers",
        "sso:CreateTrustedTokenIssuer", "sso:DescribeTrustedTokenIssuer",
        "sso:DeleteTrustedTokenIssuer"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def build_attribute_mapping(mode):
    if mode == "EXTERNAL_ID":
        return {"OidcConfiguration": {"IssuerUrl": ISSUER_URL,
                "ClaimAttributePath": "sub", "IdentityStoreAttributePath": "ExternalId",
                "JwksRetrievalOption": "OPEN_ID_DISCOVERY"}}
    return {"OidcConfiguration": {"IssuerUrl": ISSUER_URL,
            "ClaimAttributePath": "email", "IdentityStoreAttributePath": "emails.value",
            "JwksRetrievalOption": "OPEN_ID_DISCOVERY"}}

def get_or_create_tti(sso_client, inst_arn, name, config):
    paginator = sso_client.get_paginator("list_trusted_token_issuers")
    for page in paginator.paginate(InstanceArn=inst_arn):
        for item in page.get("TrustedTokenIssuers", []):
            if item.get("Name") == name:
                return item["TrustedTokenIssuerArn"], False
    resp = sso_client.create_trusted_token_issuer(
        InstanceArn=inst_arn, Name=name, TrustedTokenIssuerType="OIDC_JWT",
        TrustedTokenIssuerConfiguration=config, ClientToken=str(uuid.uuid4()))
    return resp["TrustedTokenIssuerArn"], True

def cleanup_resources(sso_client, tti_arn, created_new):
    if not created_new or not tti_arn:
        print("[SKIP] Pre-existing Trusted Token Issuer retained.")
        return
    try:
        sso_client.delete_trusted_token_issuer(TrustedTokenIssuerArn=tti_arn)
        print(f"[CLEANUP] Deleted Trusted Token Issuer: {tti_arn}")
    except ClientError as exc:
        print(f"[CLEANUP_WARN] {exc.response['Error']['Code']}")

def main():
    sts = boto3.client("sts", region_name=REGION)
    sso = boto3.client("sso-admin", region_name=REGION)
    tti_arn, created = None, False
    try:
        acct = verify_account_lock(sts)
        cfg = build_attribute_mapping(MAP_MODE)
        tti_arn, created = get_or_create_tti(sso, INSTANCE_ARN, ISSUER_NAME, cfg)
        desc = sso.describe_trusted_token_issuer(TrustedTokenIssuerArn=tti_arn)
        print(json.dumps({"owner": OWNER, "account": acct, "tti_arn": tti_arn,
                          "created": created, "map_mode": MAP_MODE,
                          "type": desc.get("TrustedTokenIssuerType", "OIDC_JWT")}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(sso, tti_arn, created)

if __name__ == "__main__":
    main()
