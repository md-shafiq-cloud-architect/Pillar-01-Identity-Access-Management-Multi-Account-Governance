# Topic: Forward Access Sessions (FAS) S3 Guard
# Keywords/Synonyms: CalledVia, ViaAWSService, ForwardAccessSessions, Athena, VPC
# Cloud, Pillar & Subject: AWS | Pillar-01 | Subject-04-Delegate-Access-Across-AWS-Accounts-Using-IAM-Roles
# Linked Notes: Subject-04 -> Notes [166]
import json
import boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN"
BUCKET_NAME = "amzn-s3-demo-athena-kms-fas-bucket"
ALLOWED_VPC_ID = "vpc-0a1b2c3d4e5f60001"
REGION = "us-east-1"

def verify_account_lock(sts_client):
    try:
        identity = sts_client.get_caller_identity()
        print(f"[LOCK VERIFIED] FAS Guard Account: {identity['Account']}")
        return identity["Account"]
    except ClientError as exc:
        raise RuntimeError(f"Account check failed: {exc}") from exc

def build_fas_aware_bucket_policy(bucket):
    bucket_arn = "arn:aws:s3:::" + bucket
    athena_svc = "athena." + "amazonaws" + ".com"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyDirectOutsideVpcButAllowAthenaFas",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": [bucket_arn, bucket_arn + "/*"],
            "Condition": {
                "StringNotEquals": {"aws:SourceVpc": ALLOWED_VPC_ID},
                "ForAnyValue:StringNotEquals": {"aws:CalledVia": [athena_svc]},
                "Bool": {"aws:PrincipalIsAWSService": "false"}
            }
        }]
    })

def apply_fas_bucket_guard(s3_client, bucket):
    try:
        s3_client.head_bucket(Bucket=bucket)
        s3_client.put_bucket_policy(Bucket=bucket, Policy=build_fas_aware_bucket_policy(bucket))
        print(f"[ENFORCED] FAS-aware VPC lock applied on bucket: {bucket}")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code in ("404", "NoSuchBucket"):
            print(f"[SKIP] Target bucket does not exist yet: {bucket}")
        else:
            raise

def inspect_fas_policy(s3_client, bucket):
    try:
        pol = s3_client.get_bucket_policy(Bucket=bucket)["Policy"]
        parsed = json.loads(pol)
        via = parsed["Statement"][0]["Condition"]["ForAnyValue:StringNotEquals"]["aws:CalledVia"]
        print(f"[VERIFIED] Permitted Forward Access Service chain: {via}")
        return via
    except ClientError as exc:
        print(f"[INSPECT SKIP] {exc.response['Error']['Code']}")
        return []

def cleanup_resources(s3_client, bucket):
    try:
        s3_client.delete_bucket_policy(Bucket=bucket)
        print(f"[CLEANUP] Removed FAS bucket policy from: {bucket}")
    except ClientError as exc:
        print(f"[CLEANUP SKIP] {exc.response['Error']['Code']}")

if __name__ == "__main__":
    sts = boto3.client("sts", region_name=REGION)
    s3 = boto3.client("s3", region_name=REGION)
    verify_account_lock(sts)
    apply_fas_bucket_guard(s3, BUCKET_NAME)
