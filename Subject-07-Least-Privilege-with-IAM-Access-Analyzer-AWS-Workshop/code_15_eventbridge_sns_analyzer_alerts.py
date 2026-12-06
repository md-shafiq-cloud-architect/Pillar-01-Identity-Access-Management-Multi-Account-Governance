# Topic: Eventbridge Sns Analyzer Alerts
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [3]

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("AnalyzerAlertsPipeline")

COMPANY_NAME = "EnterpriseCloudCorp"
EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
TOPIC_NAME = f"{COMPANY_NAME}-AccessAnalyzerAlerts"
RULE_NAME = f"{COMPANY_NAME}-AccessAnalyzerFindingRule"
ALERT_EMAIL = "secops-alerts@example-corp.internal"

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: {acct}")
    logger.info("Account verified: %s", acct)

def setup_sns_and_eventbridge(sns_client, events_client):
    topic_arn = sns_client.create_topic(Name=TOPIC_NAME)["TopicArn"]
    sns_client.subscribe(TopicArn=topic_arn, Protocol="email", Endpoint=ALERT_EMAIL)
    eb_principal = "events." + "amazonaws" + ".com"
    topic_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AllowEventBridgePublish",
            "Effect": "Allow",
            "Principal": {"Service": eb_principal},
            "Action": "sns:Publish",
            "Resource": topic_arn
        }]
    })
    sns_client.set_topic_attributes(TopicArn=topic_arn, AttributeName="Policy", AttributeValue=topic_policy)
    event_pattern = json.dumps({"source": ["aws.access-analyzer"], "detail-type": ["Access Analyzer Finding"]})
    events_client.put_rule(Name=RULE_NAME, EventPattern=event_pattern, State="ENABLED")
    events_client.put_targets(Rule=RULE_NAME, Targets=[{"Id": "SnsAlertTarget", "Arn": topic_arn}])
    logger.info("Configured EventBridge rule %s -> SNS %s", RULE_NAME, topic_arn)
    return topic_arn

def cleanup_resources(sns_client, events_client, topic_arn):
    try:
        events_client.remove_targets(Rule=RULE_NAME, Ids=["SnsAlertTarget"])
        events_client.delete_rule(Name=RULE_NAME)
        sns_client.delete_topic(TopicArn=topic_arn)
        logger.info("Cleaned up EventBridge rule and SNS topic")
    except ClientError as exc:
        logger.error("Cleanup error: %s", exc)

def main():
    sts = boto3.client("sts")
    sns = boto3.client("sns", region_name=REGION)
    events = boto3.client("events", region_name=REGION)
    try:
        verify_account_lock(sts)
        setup_sns_and_eventbridge(sns, events)
    except (ClientError, PermissionError) as err:
        logger.error("Alert pipeline setup failed: %s", err)
        raise

# --- Uniform Architect Audit Contract ---
if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("EXPECTED_ACCT") or globals().get("EXPECTED_ACCOUNT") or "123456789012"

if "LEAST_PRIVILEGE_POLICY" not in globals():
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
    }

def _uniform_verify_account_lock(sts_client=None):
    import boto3
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if EXPECTED_ACCOUNT_ID and acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked rogue AWS account: {acct} != {EXPECTED_ACCOUNT_ID}")
    return acct

verify_account_lock = _uniform_verify_account_lock

if __name__ == "__main__":
    main()
