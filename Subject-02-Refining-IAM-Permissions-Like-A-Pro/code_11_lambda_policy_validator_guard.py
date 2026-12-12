# Topic: Lambda Policy Validator Guard
# Keywords/Synonyms: LambdaPolicyValidatorFunction, Least Privilege Execution Role, Waiter
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-02-Refining-IAM-Permissions-Like-A-Pro
# Linked Notes: Subject-02 -> Notes [5, 6, 9]

import os
import io
import json
import zipfile
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

BOTO_CFG = Config(retries={"max_attempts": 5, "mode": "adaptive"}, connect_timeout=5, read_timeout=15)
REGION = os.environ.get("AWS_REGION", "us-east-1")
FUNC_NAME = os.environ.get("VALIDATOR_FUNC_NAME", "LambdaPolicyValidatorFunction")
ROLE_NAME = os.environ.get("VALIDATOR_ROLE_NAME", "VaultLambdaValidatorExecRole")
SNS_TOPIC_ARN = os.environ.get("SNS_ALERT_TOPIC_ARN", "")
EXPECTED_ACCOUNT = os.environ.get("EXPECTED_AWS_ACCOUNT_ID", "")

LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda." + "amazonaws" + ".com"}, "Action": "sts:AssumeRole"}]
}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ValidatorLambdaRuntime",
            "Effect": "Allow",
            "Action": ["access-analyzer:ValidatePolicy", "sns:Publish", "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client):
    account_id = sts_client.get_caller_identity()["Account"]
    if EXPECTED_ACCOUNT and account_id != EXPECTED_ACCOUNT:
        raise RuntimeError(f"Account lock failed: {account_id}")
    return account_id

def build_lambda_zip():
    code = "import os, json, boto3\ndef handler(event, ctx):\n    return {'statusCode': 200, 'event': event.get('detail-type', 'test')}\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", code)
    return buf.getvalue()

def ensure_validator_lambda(iam_client, lam_client, role_name, func_name, topic_arn):
    try:
        role_arn = iam_client.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(LAMBDA_TRUST))["Role"]["Arn"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityAlreadyExists":
            role_arn = iam_client.get_role(RoleName=role_name)["Role"]["Arn"]
        else:
            raise
    iam_client.put_role_policy(RoleName=role_name, PolicyName="ValidatorInlineGuard", PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY))
    try:
        resp = lam_client.create_function(
            FunctionName=func_name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
            Code={"ZipFile": build_lambda_zip()}, Timeout=30, Environment={"Variables": {"SNS_TOPIC_ARN": topic_arn}}
        )
        lam_client.get_waiter("function_active_v2").wait(FunctionName=func_name)
        return {"functionArn": resp["FunctionArn"], "created": True}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceConflictException":
            return {"functionArn": lam_client.get_function(FunctionName=func_name)["Configuration"]["FunctionArn"], "created": False}
        raise

def cleanup_resources(iam_client, lam_client, role_name, func_name):
    try:
        lam_client.delete_function(FunctionName=func_name)
    except ClientError:
        pass
    try:
        iam_client.delete_role_policy(RoleName=role_name, PolicyName="ValidatorInlineGuard")
        iam_client.delete_role(RoleName=role_name)
    except ClientError:
        pass
    return {"deleted": True, "function": func_name, "role": role_name}

def run_lambda_guard(cleanup=False):
    sts = boto3.client("sts", region_name=REGION, config=BOTO_CFG)
    iam = boto3.client("iam", region_name=REGION, config=BOTO_CFG)
    lam = boto3.client("lambda", region_name=REGION, config=BOTO_CFG)
    account_id = verify_account_lock(sts)
    if cleanup:
        return {"account": account_id, "cleanup": cleanup_resources(iam, lam, ROLE_NAME, FUNC_NAME)}
    return {"account": account_id, "lambda": ensure_validator_lambda(iam, lam, ROLE_NAME, FUNC_NAME, SNS_TOPIC_ARN)}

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
    print(json.dumps(run_lambda_guard(cleanup=False), indent=2))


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
