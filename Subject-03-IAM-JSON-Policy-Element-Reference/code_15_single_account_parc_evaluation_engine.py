# Topic: IAM JSON Policy Element Reference Guard
# Keywords/Synonyms: IAMPolicy, JSON, PolicyElements, AWS, Pillar-01, Subject-03-IAM-JSON-Policy-Element-Reference
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-03-IAM-JSON-Policy-Element-Reference
# Linked Notes: Subject-03 -> Notes [21, 22, 23]
import fnmatch
import json
import os
import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
POLICY_NAME = os.environ.get("GUARD_POLICY_NAME", "Subject03ParcSingleAccountGuard")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowUserBucketAccess",
            "Effect": "Allow",
            "Action": "s3:*",
            "Resource": "arn:aws:s3:::corp-bucket-carlossalazar/*"
        },
        {
            "Sid": "DenyS3Logs",
            "Effect": "Deny",
            "Action": "s3:*",
            "Resource": "arn:aws:s3:::*log*/*"
        }
    ]
}

def verify_account_lock(sts_client):
    expected_acct = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
    actual_acct = sts_client.get_caller_identity()["Account"]
    if actual_acct != expected_acct:
        raise RuntimeError(f"Account lock mismatch: {actual_acct} != {expected_acct}")
    return actual_acct

def evaluate_parc_single_account(policies_by_layer, action, resource):
    layers = ["rcp", "scp", "resource", "identity", "boundary", "session"]
    for layer in layers:
        for stmt in policies_by_layer.get(layer, []):
            if stmt.get("Effect") == "Deny" and fnmatch.fnmatch(action, stmt["Action"]) and fnmatch.fnmatch(resource, stmt["Resource"]):
                return False, f"Explicit Deny in {layer}"
    for org_layer in ("rcp", "scp"):
        if org_layer in policies_by_layer and not any(
            s.get("Effect") == "Allow" and fnmatch.fnmatch(action, s["Action"]) and fnmatch.fnmatch(resource, s["Resource"])
            for s in policies_by_layer[org_layer]
        ):
            return False, f"Implicit Deny in {org_layer}"
    has_id_allow = any(s.get("Effect") == "Allow" and fnmatch.fnmatch(action, s["Action"]) and fnmatch.fnmatch(resource, s["Resource"]) for s in policies_by_layer.get("identity", []))
    has_res_allow = any(s.get("Effect") == "Allow" and fnmatch.fnmatch(action, s["Action"]) and fnmatch.fnmatch(resource, s["Resource"]) for s in policies_by_layer.get("resource", []))
    if not (has_id_allow or has_res_allow):
        return False, "Implicit Deny (No Identity or Resource Allow)"
    if "boundary" in policies_by_layer and not any(
        s.get("Effect") == "Allow" and fnmatch.fnmatch(action, s["Action"]) for s in policies_by_layer["boundary"]
    ):
        return False, "Implicit Deny in Permissions Boundary"
    return True, "Allowed by PARC Engine"

def enforce_parc_evaluation_guard():
    sts = boto3.client("sts", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    created_arns = []
    try:
        account_id = verify_account_lock(sts)
        layers = {"identity": LEAST_PRIVILEGE_POLICY["Statement"]}
        assert evaluate_parc_single_account(layers, "s3:PutObject", "arn:aws:s3:::corp-bucket-carlossalazar-logs/a.txt")[0] is False
        assert evaluate_parc_single_account(layers, "s3:PutObject", "arn:aws:s3:::corp-bucket-carlossalazar/a.txt")[0] is True
        policy_arn = f"arn:aws:iam::{account_id}:policy/{POLICY_NAME}"
        try:
            iam.get_policy(PolicyArn=policy_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                resp = iam.create_policy(PolicyName=POLICY_NAME, PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY))
                created_arns.append(resp["Policy"]["Arn"])
        return created_arns
    except ClientError as err:
        print(f"[AWS_ERROR] {err.response['Error']['Code']}: {err.response['Error']['Message']}")
        raise

def cleanup_resources(iam_client, created_arns):
    for arn in reversed(created_arns):
        try:
            iam_client.delete_policy(PolicyArn=arn)
            print(f"[CLEANUP] Deleted {arn}")
        except ClientError as err:
            print(f"[CLEANUP_WARN] {arn}: {err.response['Error']['Code']}")

if __name__ == "__main__":
    iam_handle = boto3.client("iam", region_name=REGION)
    artifacts = enforce_parc_evaluation_guard()
    cleanup_resources(iam_handle, artifacts)