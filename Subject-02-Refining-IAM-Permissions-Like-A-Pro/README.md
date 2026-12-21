![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-02: Refining IAM Permissions Like A Pro

## Architect X-Ray (18 Guards)

### 1. `code_01_external_access_analyzer_guard.py` — Linked Notes: `[3, 13]`
Provisions and audits an account-level IAM Access Analyzer to detect unintended external or public access across AWS resources. Without it, misconfigured resource policies can silently expose internal data to outside accounts. External access findings incur zero analyzer fees.
- **Async Q&A 1:** *Why paginate `list_analyzers` before creating?* AWS allows one external analyzer per region, preventing `ConflictException`.
- **Async Q&A 2:** *What happens on a wrong account?* `verify_account_lock()` raises `RuntimeError` immediately.

### 2. `code_02_unused_access_analyzer_guard.py` — Linked Notes: `[5, 10]`
Deploys an `ACCOUNT_UNUSED_ACCESS` analyzer with a 1-day inactivity threshold to flag dormant IAM roles, access keys, and unused permissions. Leaving stale credentials active expands blast radius, while unused analysis bills per analyzed IAM identity monthly.
- **Async Q&A 1:** *Why include `iam:CreateServiceLinkedRole`?* Required when enabling unused-access analysis for the first time.
- **Async Q&A 2:** *How is retention verified?* `verify_unused_threshold()` asserts `unusedAccessAge` matches configured days.

### 3. `code_03_iam_policy_grammar_validator.py` — Linked Notes: `[3, 4, 8, 9]`
Runs IAM Access Analyzer `ValidatePolicy` checks on JSON policies to block syntax errors, invalid actions, and wildcard `iam:PassRole` escalation paths before deployment. The check is stateless and free.
- **Async Q&A 1:** *Why filter for `ERROR` and `SECURITY_WARNING`?* Prevents informational suggestions from blocking CI builds.
- **Async Q&A 2:** *What does `cleanup_resources()` do?* Returns a zero-resource confirmation dictionary for uniform orchestration.

### 4. `code_04_custom_check_access_not_granted.py` — Linked Notes: `[5, 8, 9]`
Enforces organization red lines using `CheckAccessNotGranted` to block forbidden permissions like `s3:PutBucketPolicy` and `iam:PassRole`. SMT-based automated reasoning catches wildcard expansions like `s3:*` that regex linters miss.
- **Async Q&A 1:** *Why run this in CI rather than polling?* Each custom check incurs a small per-call API fee.
- **Async Q&A 2:** *How to add new banned actions?* Pass a custom list via `restricted` or update `FORBIDDEN_ACTIONS`.

### 5. `code_05_custom_check_no_new_access.py` — Linked Notes: `[5, 6]`
Compares proposed policy updates against baseline policies via `CheckNoNewAccess` to prevent privilege creep across incremental deployments. Each comparison incurs a per-check API fee.
- **Async Q&A 1:** *When to use `CheckNoNewAccess` vs `CheckAccessNotGranted`?* Use `CheckNoNewAccess` for updates to existing roles and `CheckAccessNotGranted` for global bans.
- **Async Q&A 2:** *Does narrowing a resource ARN pass?* Yes, reducing scope returns `PASS`.

### 6. `code_06_unused_findings_auditor.py` — Linked Notes: `[5, 10]`
Paginates across active `ACCOUNT_UNUSED_ACCESS` findings (`ListFindingsV2` and `GetFindingV2`) to inventory dormant IAM roles and stale keys. Filtering for `ACTIVE` status first avoids unnecessary detail API calls.
- **Async Q&A 1:** *Why use `ListFindingsV2`?* Supports structured filtering on `UnusedIAMRole` and `UnusedPermission` types.
- **Async Q&A 2:** *What if no unused analyzer exists?* Exits cleanly with `NO_ACTIVE_UNUSED_ANALYZER`.

### 7. `code_07_cloudtrail_policy_generator.py` — Linked Notes: `[13]`
Triggers IAM Access Analyzer policy generation (`StartPolicyGeneration` and `GetGeneratedPolicy`) from historical CloudTrail logs to build least-privilege policies based on actual API usage. Requires a service role with CloudTrail S3 read access.
- **Async Q&A 1:** *Why pass `includeResourcePlaceholders=True`?* Inserts explicit ARN templates so engineers scope resources before deployment.
- **Async Q&A 2:** *How does `cleanup_resources()` stop a running job?* Calls `cancel_policy_generation(jobId=...)` immediately.

### 8. `code_08_sns_security_alert_topic.py` — Linked Notes: `[6, 7, 9]`
Provisions an encrypted Amazon SNS topic (`IAMAccessAnalyzerFindingNotifications`) with a resource policy restricting publish permissions to the owning AWS account. Email endpoints require manual confirmation before alerts deliver.
- **Async Q&A 1:** *Why attach a restrictive `SNS:Publish` policy?* Blocks external principals from injecting spoofed alerts.
- **Async Q&A 2:** *How are duplicate subscriptions avoided?* `subscribe_admin_email()` paginates `list_subscriptions_by_topic` first.

### 9. `code_09_eventbridge_iam_policy_rule.py` — Linked Notes: `[5, 6, 9]`
Configures Amazon EventBridge to capture real-time IAM policy mutation API calls (`CreatePolicy`, `PutRolePolicy`, `AttachRolePolicy`) via CloudTrail and route them to a validator Lambda function. Requires an active management-event trail in the region.
- **Async Q&A 1:** *Why filter on `detail.eventSource`?* Prevents high-volume read calls from triggering Lambda unnecessarily.
- **Async Q&A 2:** *How does `cleanup_resources()` avoid `ValidationException`?* Calls `remove_targets(..., Force=True)` before deleting the rule.

### 10. `code_10_eventbridge_unused_access_rule.py` — Linked Notes: `[10]`
Creates an EventBridge rule (`WorkshopUnusedAccess-EventBridgeRule`) matching active `Unused Access Finding` events from Access Analyzer and forwarding them to an alerting Lambda function.
- **Async Q&A 1:** *Why filter on `"status": ["ACTIVE"]`?* Prevents duplicate notifications when findings are resolved or archived.
- **Async Q&A 2:** *How does this differ from `code_09`?* `code_09` watches CloudTrail API mutations, whereas `code_10` listens to native Access Analyzer finding events.

### 11. `code_11_lambda_policy_validator_guard.py` — Linked Notes: `[5, 6, 9]`
Deploys a least-privilege AWS Lambda validator function (`LambdaPolicyValidatorFunction`) with a scoped execution role to inspect policy events and publish findings to SNS.
- **Async Q&A 1:** *Why wait on `function_active_v2`?* Ensures the function leaves `Pending` state before EventBridge attaches targets.
- **Async Q&A 2:** *What order does `cleanup_resources()` follow?* Deletes the Lambda function first, then removes the inline policy and IAM role.

### 12. `code_12_github_s3_policy_source_guard.py` (Linked Notes: [1, 6, 11, 12])
Configures an AWS CodeConnections GitHub connection and a version-enabled Amazon S3 source vault to replace legacy CodeCommit repositories in new AWS accounts.
- **Async Q&A 1:** *Why commit an initial `README.md`?* Creates the `main` branch reference so downstream CodePipeline runs succeed immediately.
- **Async Q&A 2:** *How are duplicate repositories prevented?* Paginates `list_repositories` before creating a new repository.

### 13. `code_13_codebuild_iac_policy_scanner.py` — Linked Notes: `[1, 6, 8, 13]`
Configures an AWS CodeBuild project (`IacScanPolicyValidator`) running `cfn-policy-validator` to scan infrastructure templates against Access Analyzer rules before deployment.
- **Async Q&A 1:** *Why call `batch_get_projects` first?* Avoids `ResourceAlreadyExistsException` during idempotent re-runs.
- **Async Q&A 2:** *How does the build fail on bad policies?* `cfn-policy-validator` exits non-zero when blocking findings appear.

### 14. `code_14_codepipeline_security_gate.py` — Linked Notes: `[6, 8, 12]`
Builds a two-stage AWS CodePipeline (`VaultIamPolicySecurityGate`) connecting GitHub via `CodeStarSourceConnection` (`Source`) directly to CodeBuild (`SecurityScan`) for automated shift-left IAM validation.
- **Async Q&A 1:** *Why pass `SourceOut` between stages?* Hands the exact Git commit snapshot directly to the CodeBuild scanner.
- **Async Q&A 2:** *How are existing pipelines handled?* Catches `PipelineNotFoundException` to create only missing pipelines.

### 15. `code_15_secops_devops_boundary_guard.py` — Linked Notes: `[5, 11, 12]`
Attaches an IAM permissions boundary (`VaultDevOpsPermissionBoundary`) onto `DevOpsRole` to cap maximum permissions and block developers from deleting analyzers or stripping boundaries.
- **Async Q&A 1:** *Why include explicit `Deny` statements?* Prevents privilege escalation even if `AdministratorAccess` is attached to `DevOpsRole`.
- **Async Q&A 2:** *What if `DevOpsRole` does not exist yet?* Catches `NoSuchEntity` gracefully and reports `boundaryAttached: False`.

### 16. `code_16_s3_permissions_artifact_guard.py` — Linked Notes: `[1, 6, 9]`
Hardens the CI/CD artifact S3 bucket storing `permissions.json` by enforcing Block Public Access, AES-256 encryption, and a TLS-only bucket policy.
- **Async Q&A 1:** *Why enforce both Block Public Access and `DenyInsecureTransport`?* Stops public exposure and blocks unencrypted HTTP requests.
- **Async Q&A 2:** *Why handle `us-east-1` separately?* S3 rejects `CreateBucketConfiguration` when `LocationConstraint` is `us-east-1`.

### 17. `code_17_cloudwatch_analyzer_alarm_guard.py` — Linked Notes: `[6, 9, 12]`
Creates a CloudWatch metric alarm (`VaultValidatorLambdaErrorAlarm`) monitoring `AWS/Lambda` `Errors` on `LambdaPolicyValidatorFunction` and routing failures to the Cloud Admin SNS topic.
- **Async Q&A 1:** *Why set `TreatMissingData="notBreaching"`?* Prevents false alarms during quiet intervals with zero commits.
- **Async Q&A 2:** *What if `SNS_ALERT_TOPIC_ARN` is empty?* Sets `ActionsEnabled` to `False` so provisioning still succeeds cleanly.

### 18. `code_18_sandbox_master_teardown_guard.py` — Linked Notes: `[2, 14]`
Executes a deterministic reverse-order cleanup across the workshop stack (CodePipeline -> CodeBuild -> CodeConnections -> EventBridge -> Lambda -> Alarm -> Analyzers) requiring `confirm_teardown=True`.
- **Async Q&A 1:** *Why default `confirm_teardown` to `False`?* Prevents accidental resource deletion without explicit operator confirmation.
- **Async Q&A 2:** *Why remove EventBridge targets before `delete_rule`?* Prevents `ValidationException` on active rules.



---

---

## Part II: Production Control, Mutation & Kill-Switch Manual (18 Guards)

* **1. `code_01_external_access_analyzer_guard.py`:** Set `EXPECTED_AWS_ACCOUNT_ID` & `AWS_REGION`, run `run_guard(cleanup=False)` to deploy external analyzer; run `run_guard(cleanup=True)` to delete it.
* **2. `code_02_unused_access_analyzer_guard.py`:** Set `EXPECTED_AWS_ACCOUNT_ID` & `UNUSED_ACCESS_AGE_DAYS`, run `run_guard(cleanup=False)`; run `run_guard(cleanup=True)` immediately after testing to stop unused-access billing.
* **3. `code_03_iam_policy_grammar_validator.py`:** Pass candidate JSON policies into `validate_iam_document()`. Stateless validation requires zero cloud resource cleanup.
* **4. `code_04_custom_check_access_not_granted.py`:** Set `FORBIDDEN_ACTIONS` and call `enforce_access_not_granted()`. Stateless automated reasoning check requires no teardown.
* **5. `code_05_custom_check_no_new_access.py`:** Pass baseline and updated policy JSONs to `verify_no_privilege_escalation()`. Stateless diff check leaves zero resources behind.
* **6. `code_06_unused_findings_auditor.py`:** Set `EXPECTED_AWS_ACCOUNT_ID` and run `run_unused_audit()` to inventory active unused IAM findings. Read-only scan requires zero cleanup.
* **7. `code_07_cloudtrail_policy_generator.py`:** Set `principal_arn`, `trail_arn`, and `service_role_arn`, then call `run_policy_synthesis()`. Call `run_policy_synthesis(job_id=..., cancel=True)` to abort active jobs.
* **8. `code_08_sns_security_alert_topic.py`:** Set `CLOUD_ADMIN_EMAIL` and run `run_sns_guard(cleanup=False)`, then confirm the inbox email. Run `run_sns_guard(cleanup=True)` to delete the SNS topic.
* **9. `code_09_eventbridge_iam_policy_rule.py`:** Set `VALIDATOR_LAMBDA_ARN` and run `run_rule_guard(cleanup=False)`. Run `run_rule_guard(cleanup=True)` to detach targets and delete the rule.
* **10. `code_10_eventbridge_unused_access_rule.py`:** Set `UNUSED_ACCESS_LAMBDA_ARN` and run `run_unused_rule_guard(cleanup=False)`. Run `run_unused_rule_guard(cleanup=True)` to remove targets and delete the rule.
* **11. `code_11_lambda_policy_validator_guard.py`:** Set `SNS_ALERT_TOPIC_ARN` and run `run_lambda_guard(cleanup=False)`. Run `run_lambda_guard(cleanup=True)` to delete the Lambda function, inline policy, and role.
* **12. `code_12_github_s3_policy_source_guard.py`:** Set `CODECONNECTION_NAME` and run `run_source_guard(cleanup=False)`, then complete GitHub OAuth in Console. Run `run_source_guard(cleanup=True, conn_arn=...)` to delete connection & bucket.
* **13. `code_13_codebuild_iac_policy_scanner.py`:** Set `CODEBUILD_SERVICE_ROLE_ARN` and run `run_codebuild_guard(cleanup=False)`. Run `run_codebuild_guard(cleanup=True)` to delete the CodeBuild scanner project.
* **14. `code_14_codepipeline_security_gate.py`:** Set `CODECONNECTION_ARN`, `GITHUB_FULL_REPO`, and `PIPELINE_ARTIFACT_BUCKET`, then run `run_pipeline_guard(cleanup=False)`. Run `run_pipeline_guard(cleanup=True)` to delete the pipeline.
* **15. `code_15_secops_devops_boundary_guard.py`:** Set `DEVOPS_ROLE_NAME` and run `run_boundary_guard(cleanup=False)`. Run `run_boundary_guard(cleanup=True)` to detach the permissions boundary and delete the policy.
* **16. `code_16_s3_permissions_artifact_guard.py`:** Set `PIPELINE_ARTIFACT_BUCKET` and run `run_s3_guard(cleanup=False)`. Empty bucket versions before calling `run_s3_guard(cleanup=True)` to delete the bucket.
* **17. `code_17_cloudwatch_analyzer_alarm_guard.py`:** Set `SNS_ALERT_TOPIC_ARN` and run `run_alarm_guard(cleanup=False)`. Run `run_alarm_guard(cleanup=True)` to delete the CloudWatch error alarm.
* **18. `code_18_sandbox_master_teardown_guard.py`:** Preview via `run_master_teardown(confirm_teardown=False)`, then run `run_master_teardown(confirm_teardown=True)` for full reverse-order sandbox teardown.
