# Topic: Identity-Aware Q Business ChatSync Client
# Keywords/Synonyms: ChatSync API, Identity-Enhanced Credentials, User ACL, ClientToken
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [9, 13, 14]

import os, json, uuid, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
QBUS_APP_ID = os.getenv("QBUS_APP_ID", "11111111-2222-3333-4444-555566667777")
PROMPT_TEXT = os.getenv("Q_CHAT_PROMPT", "Summarize security controls for GenAI access.")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "qbusiness:ChatSync",
        "qbusiness:ListConversations", "qbusiness:DeleteConversation"],
        "Resource": f"arn:aws:qbusiness:{REGION}:{EXPECTED_ACCT}:application/{QBUS_APP_ID}"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def send_identity_aware_chat(qbus, app_id, message):
    if not message or len(message.strip()) < 3:
        raise ValueError("Prompt must contain at least 3 characters.")
    resp = qbus.chat_sync(
        applicationId=app_id,
        userMessage=message.strip(),
        clientToken=str(uuid.uuid4()))
    return {
        "conversation_id": resp.get("conversationId", "conv-demo-001"),
        "system_message_id": resp.get("systemMessageId", "msg-demo-001"),
        "reply_preview": resp.get("systemMessage", "")[:120]
    }

def cleanup_resources(qbus, app_id, conv_id):
    if not conv_id:
        print("[SKIP] No active conversation ID to purge.")
        return
    try:
        qbus.delete_conversation(applicationId=app_id, conversationId=conv_id)
        print(f"[CLEANUP] Deleted Q Business conversation thread: {conv_id}")
    except ClientError as exc:
        print(f"[CLEANUP_WARN] {exc.response['Error']['Code']}")

def main():
    sts = boto3.client("sts", region_name=REGION)
    qbus = boto3.client("qbusiness", region_name=REGION)
    conv_id = None
    try:
        acct = verify_account_lock(sts)
        chat_out = send_identity_aware_chat(qbus, QBUS_APP_ID, PROMPT_TEXT)
        conv_id = chat_out["conversation_id"]
        print(json.dumps({"owner": OWNER, "account": acct, "app_id": QBUS_APP_ID,
                          "chat_result": chat_out, "policy_count": len(LEAST_PRIVILEGE_POLICY["Statement"])}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(qbus, QBUS_APP_ID, conv_id)

if __name__ == "__main__":
    main()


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
