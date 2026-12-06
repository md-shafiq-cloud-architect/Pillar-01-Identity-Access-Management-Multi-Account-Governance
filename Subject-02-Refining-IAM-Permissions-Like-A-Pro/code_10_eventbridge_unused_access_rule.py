# Topic: EventBridge Unused Access Rule
# Keywords/Synonyms: WorkshopUnusedAccess-EventBridgeRule, Unused Access Finding Routing
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-02-Refining-IAM-Permissions-Like-A-Pro
# Linked Notes: Subject-02 -> Notes [10]

import os
import json
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

BOTO_CFG = Config(retries={"max_attempts": 5, "mode": "adaptive"}, connect_timeout=5, read_timeout=15)
REGION = os.environ.get("AWS_REGION", "us-east-1")
RULE_NAME = os.environ.get("UNUSED_RULE_NAME", "WorkshopUnusedAccess-EventBridgeRule")
UNUSED_LAMBDA_ARN = os.environ.get("UNUSED_ACCESS_LAMBDA_ARN", "")
EXPECTED_ACCOUNT = os.environ.get("EXPECTED_AWS_ACCOUNT_ID", "")

UNUSED_PATTERN = {
    "source": ["aws.access-analyzer"],
    "detail-type": ["Unused Access Finding"],
    "detail": {
        "status": ["ACTIVE"],
        "findingType": ["UnusedIAMRole", "UnusedIAMUserAccessKey", "UnusedIAMUserPassword", "UnusedPermission"]
    }
}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "UnusedAccessEventRuleControl",
            "Effect": "Allow",
            "Action": [
                "events:PutRule", "events:PutTargets", "events:RemoveTargets",
                "events:DeleteRule", "events:DescribeRule", "sts:GetCallerIdentity"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity()["Account"]
    if EXPECTED_ACCOUNT and account_id != EXPECTED_ACCOUNT:
        raise RuntimeError(f"Account lock violation: {account_id}")
    return account_id

def deploy_unused_access_rule(events_client, rule_name, target_arn):
    resp = events_client.put_rule(
        Name=rule_name,
        EventPattern=json.dumps(UNUSED_PATTERN),
        State="ENABLED",
        Description="Routes active IAM Access Analyzer unused access findings to Lambda"
    )
    if target_arn:
        events_client.put_targets(Rule=rule_name, Targets=[{"Id": "UnusedAccessLambda", "Arn": target_arn}])
    return {"ruleArn": resp["RuleArn"], "state": "ENABLED", "targetBound": bool(target_arn)}

def cleanup_resources(events_client, rule_name):
    try:
        events_client.remove_targets(Rule=rule_name, Ids=["UnusedAccessLambda"], Force=True)
    except ClientError:
        pass
    try:
        events_client.delete_rule(Name=rule_name, Force=True)
        return {"deleted": True, "ruleName": rule_name}
    except ClientError as exc:
        return {"deleted": False, "reason": exc.response["Error"]["Code"]}

def run_unused_rule_guard(cleanup=False):
    sts = boto3.client("sts", region_name=REGION, config=BOTO_CFG)
    events = boto3.client("events", region_name=REGION, config=BOTO_CFG)
    account_id = verify_account_lock(sts)
    if cleanup:
        return {"account": account_id, "cleanup": cleanup_resources(events, RULE_NAME)}
    result = deploy_unused_access_rule(events, RULE_NAME, UNUSED_LAMBDA_ARN)
    return {"account": account_id, "unusedRule": result}

if __name__ == "__main__":
    print(json.dumps(run_unused_rule_guard(cleanup=False), indent=2))
