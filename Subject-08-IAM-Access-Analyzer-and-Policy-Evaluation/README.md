![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-08: AWS IAM Access Analyzer & Policy Evaluation Logic

## Architecture X-Ray & Design Trade-offs

### `code_01_request_context_parc_evaluator.py` — Linked Notes: `[1]`
Simulates AWS request context (Principal, Action, Resource, Resource Data, Environment Data) against JSON PARC conditions (`aws:MultiFactorAuthPresent`, `aws:SourceIp`) to block stolen credential replay. Trade-off: requires accurate context keys during simulation or valid calls face implicit deny.
- **Async Q&A 1:** *Why simulate context keys?* Catches broken condition logic offline before production rollout.
- **Async Q&A 2:** *What if `aws:SourceIp` is missing?* Condition evaluates false (implicit deny) unless `BoolIfExists` is used.

### `code_02_same_account_union_policy_guard.py` — Linked Notes: `[1, 2]`
Enforces the same-account union rule (Allow in either identity or resource policy grants access) while verifying explicit Deny on `*-logs/*` blocks deletion. Trade-off: a single misplaced explicit deny immediately blocks valid intra-account traffic.
- **Async Q&A 1:** *Need Allow in both policies in one account?* No, either policy suffices unless an explicit Deny exists.
- **Async Q&A 2:** *How are logs protected?* Explicit Deny on `arn:aws:s3:::*-logs/*` overrides any bucket Allow.

### `code_03_cross_account_dual_approval_enforcer.py` — Linked Notes: `[2]`
Verifies cross-account access requires explicit Allow in BOTH trusted identity and trusting resource policies while blocking `*-production-logs/*`. Trade-off: requires maintaining matching policies across two separate accounts.
- **Async Q&A 1:** *Cross-account vs same-account rule?* Cross-account needs Allow in BOTH accounts; same-account needs only one.
- **Async Q&A 2:** *Does assumed role check both accounts per API call?* No, temporary credentials evaluate only the role's permissions policy.

### `code_04_explicit_deny_override_validator.py` — Linked Notes: `[2]`
Proves explicit `Effect: Deny` on `iam:*Report` overrides broad Allow policies to prevent credential report leaks. Trade-off: cannot be bypassed by later Allow statements without modifying the deny policy.
- **Async Q&A 1:** *Can a later Allow override explicit Deny?* No, explicit Deny overrides every Allow across all layers.
- **Async Q&A 2:** *Default evaluation state?* Implicit Deny, which can be overridden by adding an Allow policy.

### `code_05_policy_troubleshooter_scp_boundary_guard.py` — Linked Notes: `[6, 7]`
Deploys an SCP denying `iam:GetRequestAuthorizationPolicy` so member users cannot read confidential SCP/RCP text via Access Troubleshooter. Trade-off: member engineers lose self-service visibility into org-level blocks.
- **Async Q&A 1:** *How can member users read SCPs?* Via `iam:GetRequestAuthorizationPolicy` with a valid Authorization ID.
- **Async Q&A 2:** *Why `ResourceNotFoundException`?* Authorization ID expired (>24h), wrong region, or unsupported service.

### `code_06_external_access_analyzer_deployer.py` — Linked Notes: `[3, 5, 6]`
Provisions `AWSServiceRoleForAccessAnalyzer` and deploys an `ACCOUNT` External Access Analyzer to catch unintended external sharing. Trade-off: analyzes policy logic rather than CloudTrail logs, requiring archive rules for benign sharing.
- **Async Q&A 1:** *Re-evaluation latency?* Within 30 minutes for resource policies; 24 hours for RCP changes.
- **Async Q&A 2:** *Does it check CloudTrail logs?* No, it uses Zelkova automated reasoning on policy permissions.

### `code_07_internal_access_analyzer_guard.py` — Linked Notes: `[3]`
Checks the 70,000-principal limit before deploying `ACCOUNT_INTERNAL_ACCESS` analyzer to map internal privilege exposure across SCPs, RCPs, and boundaries. Trade-off: incurs per-resource charges and cannot analyze accounts over 70,000 principals.
- **Async Q&A 1:** *Which API lists internal findings?* Only `ListFindingsV2` returns internal access findings.
- **Async Q&A 2:** *What if >3,000 principals access one resource?* Generates a `PRINCIPAL_LIMIT_EXCEEDED` error finding.

### `code_08_unused_access_analyzer_enforcer.py` — Linked Notes: `[3, 5]`
Deploys `ACCOUNT_UNUSED_ACCESS` analyzer (90-day threshold) to flag dormant roles, passwords, access keys, and unused permissions. Trade-off: incurs per-IAM-entity charges and excludes service-linked roles.
- **Async Q&A 1:** *Does it flag idle service-linked roles?* No, service-linked roles are excluded.
- **Async Q&A 2:** *Four unused finding types?* `UnusedIAMRole`, `UnusedIAMUserPassword`, `UnusedIAMUserAccessKey`, `UnusedPermission`.

### `code_09_access_analyzer_delegated_admin.py` — Linked Notes: `[3]`
Enables trusted access and delegates Access Analyzer administration to a security member account to protect the management account. Trade-off: grants the delegated account read visibility into resource policies across the org.
- **Async Q&A 1:** *Why delegate administration?* Keeps daily security operations out of the management account.
- **Async Q&A 2:** *How to revoke delegation?* Call `organizations:DeregisterDelegatedAdministrator` from the management account.

### `code_10_access_analyzer_archive_rule_manager.py` — Linked Notes: `[3, 4]`
Creates or updates archive rules (`isPublic: false`) to suppress expected internal access while enforcing the 20-criteria limit. Trade-off: overly broad rules risk hiding real exposures.
- **Async Q&A 1:** *Max filter criteria per archive rule?* Hard limit of 20 criteria per rule.
- **Async Q&A 2:** *Are archive rules global?* No, they are strictly regional and managed per region.

### `code_11_analyzer_error_findings_remediator.py` — Linked Notes: `[3, 4]`
Audits `ACCESS_DENIED`, `INTERNAL_ERROR`, and principal limit error findings and triggers `StartResourceScan` for transient failures. Trade-off: `ACCESS_DENIED` still requires manual KMS or resource policy updates.
- **Async Q&A 1:** *Cause of `ACCESS_DENIED` finding?* Analyzer SLR lacks permission in target resource or KMS key policy.
- **Async Q&A 2:** *How are error findings cleared?* Automatically removed on the next scan once fixed.

### `code_12_analyzer_eventbridge_alert_router.py` — Linked Notes: `[4]`
Routes `aws.access-analyzer` findings and access preview events to SNS via EventBridge for real-time alerting. Trade-off: analyzer deletion events take up to 24 hours to emit `isDeleted: true`.
- **Async Q&A 1:** *How are deleted findings marked in EventBridge?* The `isDeleted` attribute is set to `true`.
- **Async Q&A 2:** *Event delivery latency?* Within 1 hour normally; up to 24 hours when an analyzer is deleted.

### `code_13_analyzer_security_hub_cspm_sync.py` — Linked Notes: `[5]`
Enables Security Hub CSPM integration for IAM Access Analyzer and audits active ASFF findings. Trade-off: cross-account findings are sent sequentially one principal at a time per resource.
- **Async Q&A 1:** *How are cross-account findings sent to Security Hub?* One principal at a time per resource until resolved.
- **Async Q&A 2:** *S3 account-level public access sync latency?* Up to 12 hours (versus 30 minutes for standard policies).

### `code_14_analyzer_cloudtrail_api_auditor.py` — Linked Notes: `[5]`
Ensures a multi-region CloudTrail trail logs Access Analyzer API calls (`CreateAnalyzer`, `DeleteArchiveRule`) to prevent silent tampering. Trade-off: increases S3 and CloudTrail management event storage costs.
- **Async Q&A 1:** *How to trace who created an archive rule?* Check `userIdentity` in the CloudTrail `CreateArchiveRule` log.
- **Async Q&A 2:** *Are calls logged permanently by default?* Event History keeps 90 days; permanent storage requires an S3 Trail.

### `code_15_iam_policy_best_practice_validator.py` — Linked Notes: `[6]`
Runs `ValidatePolicy` pre-deployment linting and blocks candidate policies with `ERROR` or `SECURITY_WARNING` findings. Trade-off: checks general best practices rather than business-specific least privilege.
- **Async Q&A 1:** *Four `ValidatePolicy` finding categories?* `ERROR`, `SECURITY_WARNING`, `WARNING`, and `SUGGESTION`.
- **Async Q&A 2:** *Supported in console for group inline policies?* No, console validation excludes inline group policies.

### `code_16_custom_policy_check_no_new_access.py` — Linked Notes: `[6]`
Gates policy updates using `CheckNoNewAccess`, `CheckAccessNotGranted`, and `CheckNoPublicAccess` to block privilege escalation. Trade-off: incurs per-check API fees and requires maintaining baseline policies.
- **Async Q&A 1:** *`ValidatePolicy` vs `CheckNoNewAccess`?* `ValidatePolicy` checks syntax/best practices free; `CheckNoNewAccess` proves no new access (paid).
- **Async Q&A 2:** *How to block destructive actions?* Use `CheckAccessNotGranted` and fail the build if result is not `PASS`.

### `code_17_centralized_root_scp_protection.py` — Linked Notes: `[8]`
Enables Organizations centralized root management and deploys an SCP blocking member root users from creating access keys or leaving the org. Trade-off: removes standalone member root password recovery.
- **Async Q&A 1:** *Do SCPs restrict member account root users?* Yes, SCPs apply to member root users (except management account & SLRs).
- **Async Q&A 2:** *Why can't member root passwords be reset?* Centralized root access removes standalone member root credentials.

### `code_18_saml_federation_provider_hardener.py` — Linked Notes: `[8]`
Validates SAML 2.0 `RoleSessionName`, `SourceIdentity`, and `DurationSeconds` while enforcing the 2-private-key limit and encryption rules. Trade-off: prohibits adding and removing private keys in a single `UpdateSAMLProvider` call.
- **Async Q&A 1:** *Why does single-call key rotation fail?* AWS forbids adding and removing private keys in one `UpdateSAMLProvider` call.
- **Async Q&A 2:** *Why `SourceIdentity` regex error?* Must be 2–256 allowed chars and cannot start with `aws:`.

## Production Control, Mutation & Kill-Switch Manual

### `code_01_request_context_parc_evaluator.py`
Configure `AWS_REGION` and `EXPECTED_ACCOUNT_ID` before running `deploy_and_audit()` to enforce PARC condition simulation. Run `cleanup_resources()` or delete `PARCContextGuardPolicy` via IAM to tear down cleanly.

### `code_02_same_account_union_policy_guard.py`
Set `AWS_REGION`, `EXPECTED_ACCOUNT_ID`, and `AUDIT_BUCKET_NAME` before calling `ensure_audit_role()` and `evaluate_union_logic()`. Run `cleanup_resources()` to detach `UnionInlinePolicy` and delete `SameAccountUnionAuditRole`.

### `code_03_cross_account_dual_approval_enforcer.py`
Pass `TRUSTED_ACCOUNT_ID`, `TRUSTING_ACCOUNT_ID`, and `TARGET_BUCKET_NAME` into `run_enforcer()` for stateless dual-approval verification. Call `cleanup_resources()` to confirm zero persistent resources remain.

### `code_04_explicit_deny_override_validator.py`
Set `AWS_REGION` and `EXPECTED_ACCOUNT_ID` prior to executing `deploy_explicit_deny_policy()` and `validate_override_precedence()`. Run `cleanup_resources()` or delete `ExplicitDenyReportsGuard` in IAM to remove the deny guardrail.

### `code_05_policy_troubleshooter_scp_boundary_guard.py`
Configure `AWS_REGION`, `EXPECTED_ACCOUNT_ID`, and optional `SAMPLE_AUTH_ID` before running `ensure_scp_leak_protection()`. Execute `cleanup_resources()` or delete `BlockTroubleshooterPolicyLeakSCP` in AWS Organizations to lift the restriction.

### `code_06_external_access_analyzer_deployer.py`
Set `AWS_REGION` and `EXPECTED_ACCOUNT_ID` before running `ensure_service_linked_role()` and `deploy_external_analyzer()`. Execute `cleanup_resources()` or delete `CorpAccountExternalAnalyzer` in the regional IAM Access Analyzer console to tear down.

### `code_07_internal_access_analyzer_guard.py`
Configure `AWS_REGION` and `EXPECTED_ACCOUNT_ID` before calling `check_principal_quota_guard()` and `deploy_internal_analyzer()`. Run `cleanup_resources()` to delete `CorpInternalAccessAnalyzer` and stop per-resource internal analysis charges.

### `code_08_unused_access_analyzer_enforcer.py`
Set `AWS_REGION`, `EXPECTED_ACCOUNT_ID`, and `UNUSED_ACCESS_DAYS` (default `90`) prior to executing `deploy_unused_analyzer()`. Run `cleanup_resources()` to delete `CorpUnusedAccessAnalyzer` and halt per-entity billing.

### `code_09_access_analyzer_delegated_admin.py`
Provide `EXPECTED_ACCOUNT_ID` (Management Account) and `DELEGATED_ADMIN_ACCOUNT_ID` (Security Member Account) before running `register_delegated_admin()`. Execute `cleanup_resources()` or call `deregister_delegated_administrator` to revoke org-wide analyzer privileges immediately.

### `code_10_access_analyzer_archive_rule_manager.py`
Configure `AWS_REGION`, `ANALYZER_NAME`, and `TRUSTED_ORG_ACCOUNT` before running `enforce_archive_rule()`. Call `cleanup_resources()` or delete `ArchiveTrustedInternalS3Access` in that specific AWS region to restore active alerts.

### `code_11_analyzer_error_findings_remediator.py`
Set `AWS_REGION`, `EXPECTED_ACCOUNT_ID`, and optional `ANALYZER_ARN` before running `scan_error_findings()`. Call `cleanup_resources()` to verify read-only error scanning leaves zero persistent resources.

### `code_12_analyzer_eventbridge_alert_router.py`
Configure `AWS_REGION` and `EXPECTED_ACCOUNT_ID` before calling `setup_event_router()` to route findings to SNS. Run `cleanup_resources()` to remove the SNS target, delete `AccessAnalyzerSecurityFindingsRouter`, and delete `AccessAnalyzerAlertTopic`.

### `code_13_analyzer_security_hub_cspm_sync.py`
Set `AWS_REGION` and `EXPECTED_ACCOUNT_ID` prior to executing `ensure_security_hub_sync()` and `audit_asff_findings()`. Run `cleanup_resources()` or call `disable_import_findings_for_product` in Security Hub CSPM to halt ASFF ingestion.

### `code_14_analyzer_cloudtrail_api_auditor.py`
Provide `AWS_REGION`, `EXPECTED_ACCOUNT_ID`, and `CLOUDTRAIL_AUDIT_BUCKET` before running `ensure_management_trail()`. Execute `cleanup_resources()` to stop trail logging and delete `AccessAnalyzerManagementAuditTrail`.

### `code_15_iam_policy_best_practice_validator.py`
Configure `AWS_REGION` and `EXPECTED_ACCOUNT_ID` before running `run_policy_check()` to lint candidate JSON policies. Run `cleanup_resources()` to confirm stateless validation leaves zero resources behind.

### `code_16_custom_policy_check_no_new_access.py`
Set `AWS_REGION` and `EXPECTED_ACCOUNT_ID` before running `enforce_custom_policy_checks()` to gate policy revisions. Call `cleanup_resources()` to confirm stateless custom policy checks leave zero persistent resources.

### `code_17_centralized_root_scp_protection.py`
Configure `AWS_REGION` and `EXPECTED_ACCOUNT_ID` (Organizations Management Account) before calling `enforce_centralized_root_and_scp()`. Execute `cleanup_resources()` or delete `RestrictMemberRootUserActionsSCP` in AWS Organizations to lift root user action restrictions.

### `code_18_saml_federation_provider_hardener.py`
Set `AWS_REGION`, `EXPECTED_ACCOUNT_ID`, and `MAX_SESSION_SECONDS` before running `validate_saml_attributes()` and `audit_saml_provider()`. Execute `cleanup_resources()` or delete `CorpEnterpriseSAMLIdP` in IAM Identity Providers to sever SAML federation immediately.
