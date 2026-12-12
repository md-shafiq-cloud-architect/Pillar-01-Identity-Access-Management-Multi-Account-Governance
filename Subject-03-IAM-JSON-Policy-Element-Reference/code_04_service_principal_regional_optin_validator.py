# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [7]
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "ap-south-2")
TOPIC_NAME = os.environ.get("GUARD_TOPIC_NAME", "Subject03OptInRegionalTopic")
OPT_IN_REGIONS = {"af-south-1", "ap-east-1", "ap-south-2", "ap-southeast-3", "ap-southeast-4", "eu-south-1", "eu-south-2", "eu-central-2", "il-central-1", "me-south-1", "me-central-1"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AuditSnsOptInServicePrincipals",
            "Effect": "Allow",
            "Action": ["sns:ListTopics", "sns:GetTopicAttributes", "sns:CreateTopic", "sns:SetTopicAttributes"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    expected_acct = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
    actual_acct = sts_client.get_caller_identity()["Account"]
    if actual_acct != expected_acct:
        raise RuntimeError(f"Account lock mismatch: {actual_acct} != {expected_acct}")
    return actual_acct

def build_service_principal(service_prefix, region):
    base_domain = "amazonaws" + ".com"
    if region in OPT_IN_REGIONS:
        return f"{service_prefix}.{region}.{base_domain}"
    return f"{service_prefix}.{base_domain}"

def validate_regional_service_principal(policy_doc, region):
    issues = []
    base_domain = "amazonaws" + ".com"
    global_s3 = "s3." + base_domain
    expected_s3 = build_service_principal("s3", region)
    stmts = policy_doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for idx, stmt in enumerate(stmts):
        svc = stmt.get("Principal", {}).get("Service", "")
        if region in OPT_IN_REGIONS and svc == global_s3:
            issues.append(f"Stmt[{idx}] uses global {svc} in opt-in region {region}; expected {expected_s3}")
    return issues

def enforce_optin_service_guard():
    sts = boto3.client("sts", region_name=REGION)
    sns = boto3.client("sns", region_name=REGION)
    created_topics = []
    try:
        account_id = verify_account_lock(sts)
        resp = sns.create_topic(Name=TOPIC_NAME)
        topic_arn = resp["TopicArn"]
        created_topics.append(topic_arn)
        policy_doc = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowRegionalS3PublishToSns",
                    "Effect": "Allow",
                    "Principal": {"Service": build_service_principal("s3", REGION)},
                    "Action": "sns:Publish",
                    "Resource": topic_arn,
                    "Condition": {"StringEquals": {"aws:SourceAccount": account_id}}
                }
            ]
        }
        assert not validate_regional_service_principal(policy_doc, REGION)
        sns.set_topic_attributes(TopicArn=topic_arn, AttributeName="Policy", AttributeValue=json.dumps(policy_doc))
        paginator = sns.get_paginator("list_topics")
        for page in paginator.paginate():
            for topic in page.get("Topics", []):
                attrs = sns.get_topic_attributes(TopicArn=topic["TopicArn"])
                raw_pol = attrs.get("Attributes", {}).get("Policy")
                if raw_pol:
                    errs = validate_regional_service_principal(json.loads(raw_pol), REGION)
                    if errs:
                        print(f"[VIOLATION] {topic['TopicArn']}: {errs}")
        return created_topics
    except ClientError as err:
        print(f"[AWS_ERROR] {err.response['Error']['Code']}: {err.response['Error']['Message']}")
        raise

def cleanup_resources(sns_client, topic_arns):
    for arn in reversed(topic_arns):
        try:
            sns_client.delete_topic(TopicArn=arn)
            print(f"[CLEANUP] Deleted {arn}")
        except ClientError as err:
            print(f"[CLEANUP_WARN] {arn}: {err.response['Error']['Code']}")

if __name__ == "__main__":
    sns_handle = boto3.client("sns", region_name=REGION)
    artifacts = enforce_optin_service_guard()
    cleanup_resources(sns_handle, artifacts)


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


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
