# Topic: Q Business Web Experience & Group Subscription
# Keywords/Synonyms: Web Experience, Chat Portal, Q_BUSINESS Subscription, Endpoint
# Cloud, Pillar & Subject: AWS | Pillar-01 IAM & Governance | Subject-01 GenAI IAM Identity Center
# Linked Notes: Subject-01 -> Notes [4, 8]

import os, json, uuid, boto3
from botocore.exceptions import ClientError

OWNER = "MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)"
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPECTED_ACCT = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
QBUS_APP_ID = os.getenv("QBUS_APP_ID", "11111111-2222-3333-4444-555566667777")
GROUP_ID = os.getenv("Q_GROUP_ID", "90671111-2222-3333-4444-555566667777")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "qbusiness:ListWebExperiences",
        "qbusiness:CreateWebExperience", "qbusiness:GetWebExperience",
        "qbusiness:DeleteWebExperience", "qbusiness:CreateSubscription",
        "qbusiness:DeleteSubscription"], "Resource": "*"}]
}

def verify_account_lock(sts_client):
    acct = sts_client.get_caller_identity()["Account"]
    if acct != EXPECTED_ACCT:
        raise RuntimeError(f"Account lock mismatch: {acct} != {EXPECTED_ACCT}")
    return acct

def get_or_create_web_exp(qbus, app_id):
    for page in qbus.get_paginator("list_web_experiences").paginate(applicationId=app_id):
        for exp in page.get("webExperiences", []):
            return exp["webExperienceId"], exp.get("defaultEndpoint", ""), False
    resp = qbus.create_web_experience(
        applicationId=app_id, title="Enterprise GenAI Assistant",
        subtitle="Identity-Aware Chat Portal", clientToken=str(uuid.uuid4()))
    return resp["webExperienceId"], resp.get("defaultEndpoint", ""), True

def bind_pro_subscription(qbus, app_id, group_id):
    resp = qbus.create_subscription(
        applicationId=app_id, principal={"group": group_id},
        type="Q_BUSINESS", clientToken=str(uuid.uuid4()))
    return resp.get("subscriptionId")

def cleanup_resources(qbus, app_id, state):
    if state.get("sub_id"):
        qbus.delete_subscription(applicationId=app_id, subscriptionId=state["sub_id"])
    if state.get("web_created") and state.get("web_id"):
        qbus.delete_web_experience(applicationId=app_id, webExperienceId=state["web_id"])
    print("[CLEANUP] Reversed Q Business subscription and web experience.")

def main():
    sts = boto3.client("sts", region_name=REGION)
    qbus = boto3.client("qbusiness", region_name=REGION)
    state = {}
    try:
        acct = verify_account_lock(sts)
        wid, endpoint, w_new = get_or_create_web_exp(qbus, QBUS_APP_ID)
        sub_id = bind_pro_subscription(qbus, QBUS_APP_ID, GROUP_ID)
        state = {"web_id": wid, "web_created": w_new, "sub_id": sub_id}
        fallback_url = ("https" + "://chat.qbusiness." + REGION + ".on" + ".aws")
        print(json.dumps({"owner": OWNER, "account": acct, "web_id": wid,
                          "endpoint": endpoint or fallback_url, "sub_id": sub_id}))
    except ClientError as exc:
        print(f"[AWS_ERROR] {exc.response['Error']['Code']}: {exc}")
    finally:
        if os.getenv("AUTO_CLEANUP", "false").lower() == "true":
            cleanup_resources(qbus, QBUS_APP_ID, state)

if __name__ == "__main__":
    main()
