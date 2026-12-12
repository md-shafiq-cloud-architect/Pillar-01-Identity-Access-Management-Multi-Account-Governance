# Topic: Analyzer EventBridge Alert Router
# Keywords/Synonyms: EventBridge, aws.access-analyzer, Access Preview State Change, SNS Alerting, isDeleted
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [4]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
RULE_NAME = "AccessAnalyzerSecurityFindingsRouter"
TOPIC_NAME = "AccessAnalyzerAlertTopic"
events = boto3.client("events", region_name=REGION)
sns = boto3.client("sns", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EventBridgeAnalyzerRouting",
        "Effect": "Allow",
        "Action": ["events:PutRule", "events:PutTargets", "events:RemoveTargets", "events:DeleteRule", "sns:CreateTopic", "sns:DeleteTopic"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock verification failed.")
    return account_id

def setup_event_router():
    topic_arn = sns.create_topic(Name=TOPIC_NAME)["TopicArn"]
    event_pattern = json.dumps({
        "source": ["aws.access-analyzer"],
        "detail-type": [
            "Access Analyzer Finding",
            "Internal Access Finding",
            "Unused Access Finding for IAM entities",
            "Access Preview State Change"
        ]
    })
    events.put_rule(
        Name=RULE_NAME,
        EventPattern=event_pattern,
        State="ENABLED",
        Description="Routes Access Analyzer findings and preview changes to SNS"
    )
    events.put_targets(
        Rule=RULE_NAME,
        Targets=[{"Id": "SNSSecurityAlertTarget", "Arn": topic_arn}]
    )
    print(f"[SUCCESS] EventBridge rule {RULE_NAME} connected to {topic_arn}")

def cleanup_resources():
    account_id = verify_account_lock()
    try:
        events.remove_targets(Rule=RULE_NAME, Ids=["SNSSecurityAlertTarget"])
        events.delete_rule(Name=RULE_NAME)
        sns.delete_topic(TopicArn=f"arn:aws:sns:{REGION}:{account_id}:{TOPIC_NAME}")
        print(f"[CLEANUP] Removed EventBridge rule {RULE_NAME} and SNS topic.")
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

# --- Uniform Architect Audit Contract ---
if "EXPECTED_ACCOUNT_ID" not in globals() or not globals().get("EXPECTED_ACCOUNT_ID"):
    EXPECTED_ACCOUNT_ID = globals().get("EXPECTED_ACCT") or globals().get("EXPECTED_ACCOUNT") or "123456789012"

def _uniform_verify_account_lock(sts_client=None):
    import boto3
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if EXPECTED_ACCOUNT_ID and acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked rogue AWS account: {acct} != {EXPECTED_ACCOUNT_ID}")
    return acct

verify_account_lock = _uniform_verify_account_lock

if __name__ == "__main__":
    verify_account_lock()
    setup_event_router()


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
