# Topic: Custom Policy Check No New Access
# Keywords/Synonyms: CheckNoNewAccess, CheckAccessNotGranted, CheckNoPublicAccess, CI/CD Policy Gate
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [6]
import boto3, json, os
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
aa = boto3.client("accessanalyzer", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "CustomPolicyChecksOnly",
        "Effect": "Allow",
        "Action": ["accessanalyzer:CheckNoNewAccess", "accessanalyzer:CheckAccessNotGranted", "accessanalyzer:CheckNoPublicAccess"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock mismatch.")
    return account_id

def enforce_custom_policy_checks():
    existing_policy = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::corp-safe-data/*"}]})
    updated_policy = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": ["arn:aws:s3:::corp-safe-data", "arn:aws:s3:::corp-safe-data/*"]}]})
    new_access_resp = aa.check_no_new_access(existingPolicyDocument=existing_policy, newPolicyDocument=updated_policy, policyType="IDENTITY_POLICY")
    if new_access_resp["result"] != "PASS":
        raise RuntimeError(f"Blocked: Policy grants unintended new access ({new_access_resp.get('reasons')})")
    not_granted_resp = aa.check_access_not_granted(
        policyDocument=updated_policy,
        access=[{"actions": ["iam:CreateUser", "s3:DeleteBucket"]}],
        policyType="IDENTITY_POLICY"
    )
    if not_granted_resp["result"] != "PASS":
        raise RuntimeError("Blocked: Critical administrative action detected in policy.")
    public_resp = aa.check_no_public_access(policyDocument=updated_policy, resourceType="AWS::S3::Bucket")
    if public_resp["result"] != "PASS":
        raise RuntimeError("Blocked: Public access detected in resource policy.")
    print("[SUCCESS] Custom Policy Checks (NoNewAccess, AccessNotGranted, NoPublicAccess) PASSED.")

def cleanup_resources():
    verify_account_lock()
    print("[CLEANUP] Stateless custom policy checks completed; zero resources left behind.")

if __name__ == "__main__":
    verify_account_lock()
    enforce_custom_policy_checks()
