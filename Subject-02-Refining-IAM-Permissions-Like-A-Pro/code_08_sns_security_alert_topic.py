# Topic: SNS Security Alert Topic
# Keywords/Synonyms: IAMAccessAnalyzerFindingNotifications, KMS Encrypted SNS, Email Alert
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-02-Refining-IAM-Permissions-Like-A-Pro
# Linked Notes: Subject-02 -> Notes [6, 7, 9]

import os
import json
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

BOTO_CFG = Config(retries={"max_attempts": 5, "mode": "adaptive"}, connect_timeout=5, read_timeout=15)
REGION = os.environ.get("AWS_REGION", "us-east-1")
TOPIC_NAME = os.environ.get("SNS_ALERT_TOPIC_NAME", "IAMAccessAnalyzerFindingNotifications")
ADMIN_EMAIL = os.environ.get("CLOUD_ADMIN_EMAIL", "")
EXPECTED_ACCOUNT = os.environ.get("EXPECTED_AWS_ACCOUNT_ID", "")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SnsSecurityTopicGuard",
            "Effect": "Allow",
            "Action": [
                "sns:CreateTopic",
                "sns:SetTopicAttributes",
                "sns:GetTopicAttributes",
                "sns:Subscribe",
                "sns:ListSubscriptionsByTopic",
                "sns:DeleteTopic",
                "sts:GetCallerIdentity"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity()["Account"]
    if EXPECTED_ACCOUNT and account_id != EXPECTED_ACCOUNT:
        raise RuntimeError(f"Account lock failed: {account_id}")
    return account_id

def ensure_encrypted_sns_topic(sns_client, topic_name, account_id):
    resp = sns_client.create_topic(
        Name=topic_name,
        Attributes={"KmsMasterKeyId": "alias/aws/sns"},
        Tags=[{"Key": "Owner", "Value": "md-shafiq-cloud-architect"}, {"Key": "Subject", "Value": "Subject-02"}]
    )
    topic_arn = resp["TopicArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RestrictPublishToAccount",
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::" + account_id + ":root"},
            "Action": "SNS:Publish",
            "Resource": topic_arn
        }]
    }
    sns_client.set_topic_attributes(TopicArn=topic_arn, AttributeName="Policy", AttributeValue=json.dumps(policy))
    return topic_arn

def subscribe_admin_email(sns_client, topic_arn, email_addr):
    if not email_addr:
        return {"subscribed": False, "reason": "NoEmailProvided"}
    paginator = sns_client.get_paginator("list_subscriptions_by_topic")
    for page in paginator.paginate(TopicArn=topic_arn):
        for sub in page.get("Subscriptions", []):
            if sub.get("Endpoint") == email_addr:
                return {"subscribed": True, "status": sub["SubscriptionArn"]}
    res = sns_client.subscribe(TopicArn=topic_arn, Protocol="email", Endpoint=email_addr)
    return {"subscribed": True, "status": res["SubscriptionArn"]}

def cleanup_resources(sns_client, topic_arn):
    try:
        sns_client.delete_topic(TopicArn=topic_arn)
        return {"deleted": True, "topicArn": topic_arn}
    except ClientError as exc:
        return {"deleted": False, "reason": exc.response["Error"]["Code"]}

def run_sns_guard(cleanup=False):
    sts = boto3.client("sts", region_name=REGION, config=BOTO_CFG)
    sns = boto3.client("sns", region_name=REGION, config=BOTO_CFG)
    account_id = verify_account_lock(sts)
    topic_arn = ensure_encrypted_sns_topic(sns, TOPIC_NAME, account_id)
    if cleanup:
        return {"account": account_id, "cleanup": cleanup_resources(sns, topic_arn)}
    sub_status = subscribe_admin_email(sns, topic_arn, ADMIN_EMAIL)
    return {"account": account_id, "topicArn": topic_arn, "subscription": sub_status}

if __name__ == "__main__":
    print(json.dumps(run_sns_guard(cleanup=False), indent=2))
