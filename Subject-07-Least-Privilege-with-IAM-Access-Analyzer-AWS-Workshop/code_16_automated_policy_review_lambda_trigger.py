# Topic: Automated Policy Review Lambda Trigger
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [4]

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("AutomatedPolicyReview")

COMPANY_NAME = "EnterpriseCloudCorp"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
RULE_NAME = f"{COMPANY_NAME}-CreatePolicyVersion-Review"
LAMBDA_NAME = "polp-iamaa-Check-No-New-Access-IAM-Policy-Lambda"

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: {acct}")
    logger.info("Verified account lock: %s", acct)

def review_managed_policy_version_change(iam_client, aa_client, policy_arn, new_version_id):
    versions = iam_client.list_policy_versions(PolicyArn=policy_arn)["Versions"]
    sorted_vers = sorted(versions, key=lambda v: v["CreateDate"], reverse=True)
    if len(sorted_vers) < 2:
        logger.info("Single version policy %s; no previous baseline to diff", policy_arn)
        return "PASS"
    latest_doc = json.dumps(iam_client.get_policy_version(PolicyArn=policy_arn, VersionId=new_version_id)["PolicyVersion"]["Document"])
    prev_id = sorted_vers[1]["VersionId"]
    prev_doc = json.dumps(iam_client.get_policy_version(PolicyArn=policy_arn, VersionId=prev_id)["PolicyVersion"]["Document"])
    res = aa_client.check_no_new_access(existingPolicyDocument=prev_doc, newPolicyDocument=latest_doc, policyType="IDENTITY_POLICY")
    if res["result"] != "PASS":
        logger.warning("New access detected in %s version %s: %s", policy_arn, new_version_id, res.get("reasons"))
    return res["result"]

def configure_policy_change_rule(events_client, lambda_client):
    lambda_arn = f"arn:aws:lambda:{REGION}:{EXPECTED_ACCOUNT_ID}:function:{LAMBDA_NAME}"
    pattern = json.dumps({
        "source": ["aws.iam"],
        "detail-type": ["AWS API Call via CloudTrail"],
        "detail": {"eventSource": ["iam." + "amazonaws" + ".com"], "eventName": ["CreatePolicyVersion"]}
    })
    rule_arn = events_client.put_rule(Name=RULE_NAME, EventPattern=pattern, State="ENABLED")["RuleArn"]
    events_client.put_targets(Rule=RULE_NAME, Targets=[{"Id": "PolicyReviewLambda", "Arn": lambda_arn}])
    eb_svc = "events." + "amazonaws" + ".com"
    lambda_client.add_permission(FunctionName=LAMBDA_NAME, StatementId="AllowEBInvoke", Action="lambda:InvokeFunction", Principal=eb_svc, SourceArn=rule_arn)
    logger.info("Wired CreatePolicyVersion EventBridge trigger to %s", LAMBDA_NAME)
    return rule_arn

def cleanup_resources(events_client, lambda_client):
    try:
        events_client.remove_targets(Rule=RULE_NAME, Ids=["PolicyReviewLambda"])
        events_client.delete_rule(Name=RULE_NAME)
        lambda_client.remove_permission(FunctionName=LAMBDA_NAME, StatementId="AllowEBInvoke")
        logger.info("Cleaned up automated policy review trigger")
    except ClientError as exc:
        logger.error("Cleanup error: %s", exc)

def main():
    sts = boto3.client("sts")
    events = boto3.client("events", region_name=REGION)
    lam = boto3.client("lambda", region_name=REGION)
    try:
        verify_account_lock(sts)
        configure_policy_change_rule(events, lam)
    except (ClientError, PermissionError) as err:
        logger.error("Automated review setup failed: %s", err)
        raise

if __name__ == "__main__":
    main()
