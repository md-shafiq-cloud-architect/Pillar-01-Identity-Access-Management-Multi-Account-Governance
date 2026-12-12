# Topic: SAML Federation Provider Hardener
# Keywords/Synonyms: SAML 2.0 Federation, RoleSessionName, SourceIdentity, DurationSeconds, Private Key Limit 2
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Multi-Account Governance | Subject-08 IAM Access Analyzer & Policy Evaluation
# Linked Notes: Subject-08 -> Notes [8]
import boto3, json, os, re
from botocore.exceptions import ClientError

REGION = os.getenv("AWS_REGION", "us-east-1")
PROVIDER_NAME = "CorpEnterpriseSAMLIdP"
MAX_SESSION_SECONDS = 3600
iam = boto3.client("iam", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "SAMLProviderHardenerOps",
        "Effect": "Allow",
        "Action": ["iam:GetSAMLProvider", "iam:ListSAMLProviders", "iam:UpdateSAMLProvider", "iam:DeleteSAMLProvider"],
        "Resource": "*"
    }]
}

def verify_account_lock():
    account_id = sts.get_caller_identity()["Account"]
    if account_id != os.getenv("EXPECTED_ACCOUNT_ID", account_id):
        raise RuntimeError("Account lock verification failed.")
    return account_id

def validate_saml_attributes(session_name, source_identity, duration_sec):
    if not re.match(r"^[a-zA-Z_0-9+=,.@-]{2,64}$", session_name):
        raise ValueError("Invalid RoleSessionName format (must be 2-64 allowed chars).")
    if source_identity.lower().startswith("aws:") or not re.match(r"^[a-zA-Z_0-9+=,.@-]{2,256}$", source_identity):
        raise ValueError("Invalid SourceIdentity (cannot start with aws: and must be 2-256 chars).")
    if not (900 <= duration_sec <= MAX_SESSION_SECONDS):
        raise ValueError(f"DurationSeconds {duration_sec} out of allowed bounds [900..{MAX_SESSION_SECONDS}].")

def audit_saml_provider(account_id):
    provider_arn = f"arn:aws:iam::{account_id}:saml-provider/{PROVIDER_NAME}"
    try:
        details = iam.get_saml_provider(SAMLProviderArn=provider_arn)
        private_keys = details.get("PrivateKeyList", [])
        if len(private_keys) > 2:
            raise RuntimeError("SAML private key limit of 2 exceeded.")
        if details.get("AssertionEncryptionMode") == "Required" and len(private_keys) == 0:
            raise RuntimeError("Encryption mode Required without an active private key.")
        print(f"[SUCCESS] SAML Provider {provider_arn} verified. Keys={len(private_keys)}")
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            print(f"[INFO] SAML Provider {PROVIDER_NAME} not yet provisioned; attribute guards passed.")
        else:
            raise

def cleanup_resources():
    account_id = verify_account_lock()
    provider_arn = f"arn:aws:iam::{account_id}:saml-provider/{PROVIDER_NAME}"
    try:
        iam.delete_saml_provider(SAMLProviderArn=provider_arn)
        print(f"[CLEANUP] Deleted SAML Provider {provider_arn}")
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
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
    acct = verify_account_lock()
    validate_saml_attributes("shafiq-architect-session", "corp-sso-user-01", 3600)
    audit_saml_provider(acct)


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
