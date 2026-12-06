# Topic: Lambda Vpc Enforcement Config Rule
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [1]

import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("LambdaVpcConfigGuard")

COMPANY_NAME = "EnterpriseCloudCorp"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
RULE_NAME = f"{COMPANY_NAME}-lambda-inside-vpc-guard"

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Wrong AWS account: {acct}")
    logger.info("Account lock confirmed: %s", acct)

def put_lambda_vpc_config_rule(config_client):
    rule_payload = {
        "ConfigRuleName": RULE_NAME,
        "Description": "Ensure all Lambda functions are deployed inside an approved VPC",
        "Scope": {"ComplianceResourceTypes": ["AWS::Lambda::Function"]},
        "Source": {
            "Owner": "AWS",
            "SourceIdentifier": "LAMBDA_INSIDE_VPC"
        }
    }
    config_client.put_config_rule(ConfigRule=rule_payload)
    logger.info("AWS Config rule enforced: %s", RULE_NAME)
    return RULE_NAME

def check_rule_compliance(config_client):
    paginator = config_client.get_paginator("get_compliance_details_by_config_rule")
    non_compliant = []
    for page in paginator.paginate(ConfigRuleName=RULE_NAME, ComplianceTypes=["NON_COMPLIANT"]):
        for res in page.get("EvaluationResults", []):
            res_id = res["EvaluationResultIdentifier"]["EvaluationResultQualifier"]["ResourceId"]
            non_compliant.append(res_id)
    logger.info("Non-compliant Lambda count: %d", len(non_compliant))
    return non_compliant

def cleanup_resources(config_client):
    try:
        config_client.delete_config_rule(ConfigRuleName=RULE_NAME)
        logger.info("Deleted AWS Config rule: %s", RULE_NAME)
    except ClientError as exc:
        logger.error("Failed to delete Config rule %s: %s", RULE_NAME, exc)

def main():
    sts = boto3.client("sts")
    config = boto3.client("config", region_name=REGION)
    try:
        verify_account_lock(sts)
        put_lambda_vpc_config_rule(config)
        check_rule_compliance(config)
    except (ClientError, PermissionError) as err:
        logger.error("Config rule enforcement error: %s", err)
        raise

if __name__ == "__main__":
    main()
