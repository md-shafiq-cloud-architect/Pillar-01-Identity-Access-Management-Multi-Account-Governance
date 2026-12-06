# Topic: Sqs Open Queue Auto Remediation
# Keywords: AWS IAM, Data Perimeter, Access Analyzer, SCP, RCP, Least Privilege, S3 ABAC, KMS
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-07-Least-Privilege-with-IAM-Access-Analyzer-AWS-Workshop
# Linked Notes: Subject-07 -> Notes [3]

import json
import logging
import boto3
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("SqsOpenQueueRemediator")

EXPECTED_ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
QUEUE_NAME = "polp-iamaa-openQueue"

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: {acct}")
    logger.info("Account lock confirmed: %s", acct)

def build_locked_queue_policy(queue_arn):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "RestrictQueueToInternalAccountRoot",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:root"},
                "Action": ["sqs:SendMessage", "sqs:ReceiveMessage"],
                "Resource": queue_arn
            }
        ]
    })

def remediate_open_sqs_queue(sqs_client):
    q_url = sqs_client.get_queue_url(QueueName=QUEUE_NAME)["QueueUrl"]
    attrs = sqs_client.get_queue_attributes(QueueUrl=q_url, AttributeNames=["QueueArn", "Policy"])["Attributes"]
    q_arn = attrs["QueueArn"]
    locked_policy = build_locked_queue_policy(q_arn)
    sqs_client.set_queue_attributes(QueueUrl=q_url, Attributes={"Policy": locked_policy})
    logger.info("Remediated open SQS policy on %s to account root only", q_arn)
    return q_url

def cleanup_resources(sqs_client, queue_url):
    try:
        sqs_client.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": ""})
        logger.info("Cleared custom queue policy on %s", queue_url)
    except ClientError as exc:
        logger.error("Failed clearing policy on %s: %s", queue_url, exc)

def main():
    sts = boto3.client("sts")
    sqs = boto3.client("sqs", region_name=REGION)
    try:
        verify_account_lock(sts)
        remediate_open_sqs_queue(sqs)
    except (ClientError, PermissionError) as err:
        logger.error("SQS remediation error: %s", err)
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
