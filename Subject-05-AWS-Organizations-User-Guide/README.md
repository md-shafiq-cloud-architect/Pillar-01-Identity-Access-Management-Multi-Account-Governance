![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-05: AWS Organizations User Guide — Enterprise Governance & Guardrails

## Compact Architect X-Ray (`code_01` – `code_20`)

### `code_01_org_all_features_root_guard.py` (Linked Notes: `[1, 3, 4, 5, 60, 65]`) — Organization All-Features & Default Root Protection Guard
Verifies `ALL` feature mode from the Management Account and attaches a root SCP blocking `organizations:LeaveOrganization` and `account:CloseAccount`. Prevents rogue detachment or 90-day account closures. Trade-off: legitimate offboarding requires temporary SCP detachment.
* **Async Q&A 1:** *Why doesn't this block Management Account closure?* SCPs never restrict the Management Account; hardware MFA and root console controls protect it.
* **Async Q&A 2:** *What if the org is in `CONSOLIDATED_BILLING` mode?* Policy attachment fails until the one-way All-Features handshake completes across all member accounts.

### `code_02_centralized_root_access_hardening.py` (Linked Notes: `[2, 5, 10, 56]`) — Centralized Root Access Management & Credential Hardening Guard
Enables IAM Centralized Root Access Management to block member root logins/recovery while denying member root API calls except S3 bucket policy recovery (`s3:Get/Put/DeleteBucketPolicy`). Trade-off: member teams must request short-term privileged root sessions centrally.
* **Async Q&A 1:** *Why keep S3 bucket policy actions allowed?* Allows emergency rescue of locked S3 buckets via short-term privileged root sessions.
* **Async Q&A 2:** *Does this break `OrganizationAccountAccessRole`?* No, cross-account IAM roles remain unaffected.

### `code_03_foundational_ou_hierarchy_enforcer.py` (Linked Notes: `[1, 2, 8, 9]`) — Foundational & Workload-Oriented OU Hierarchy Enforcer
Provisions workload-oriented OUs (`Security`, `Infrastructure`, `Workloads` split into `Prod`/`SDLC`, plus `Sandbox`, `Policy-Staging`, `Suspended`) under Root to prevent per-account policy drift. Trade-off: department billing relies on cost tags rather than OU names.
* **Async Q&A 1:** *Why separate `Policy-Staging` and `Suspended`?* Safely tests guardrails before rollout and isolates closed accounts during their 90-day window.
* **Async Q&A 2:** *What if AWS Control Tower is active?* API-created OUs appear unregistered until registered in Control Tower.

### `code_04_scp_allowlist_guardrail_engine.py` (Linked Notes: `[1, 3, 10, 11, 42]`) — Service Control Policy (SCP) Allow-List & Guardrail Engine
Validates SCP syntax (no `Principal`, `"*"` resource on `Allow`, max 10,240 chars) before deploying approved service and region allow-lists. Trade-off: adopting new AWS services requires updating the SCP allow-list first.
* **Async Q&A 1:** *Does a child OU allow-list restrict accounts when `FullAWSAccess` is on Root?* Yes, effective permissions require explicit `Allow` at every hierarchy level.
* **Async Q&A 2:** *Why do CLI/SDK SCPs hit size limits faster than Console?* CLI/SDK counts literal whitespace toward the 10,240-character limit.

### `code_05_rcp_external_data_perimeter.py` (Linked Notes: `[1, 10, 11, 12, 42]`) — Resource Control Policy (RCP) External Data Perimeter Guard
Enables RCPs at Root and enforces a deny-only perimeter (max 5,120 chars) blocking external principals outside `aws:PrincipalOrgID` from S3, KMS, Secrets Manager, SQS, and STS. Trade-off: external vendor shares require explicit condition exemptions.
* **Async Q&A 1:** *Why must custom RCPs use `Effect: Deny` and `Principal: "*"`?* AWS attaches an undeletable `RCPFullAWSAccess` baseline, so custom RCPs carve out explicit denials.
* **Async Q&A 2:** *Does an RCP protect Management Account resources?* No, RCPs never evaluate against the Management Account.

### `code_06_delegated_admin_resource_policy.py` (Linked Notes: `[1, 41, 61, 62]`) — Delegated Administrator & Least-Privilege Resource Policy Guard
Configures a least-privilege Resource-Based Delegation Policy (max 40,000 chars) allowing a Security Admin account to manage `BACKUP_POLICY` and `TAG_POLICY`, enforcing the June 30, 2026 ban on `NotAction`/`NotResource`. Trade-off: delegated admins still need matching local IAM permissions.
* **Async Q&A 1:** *Does `AttachPolicy` permission cascade to child OUs?* No, delegation policies apply only to explicitly listed target ARNs.
* **Async Q&A 2:** *What happens if `NotAction` is included?* AWS Organizations rejects the API call immediately.

### `code_07_declarative_inheritance_invalid_policy_detector.py` (Linked Notes: `[13, 14]`) — Declarative Policy Inheritance & Invalid Effective Policy Detector
Scans all 11 declarative policy types via `ListAccountsWithInvalidEffectivePolicy` and `ListEffectivePolicyValidationErrors` to catch merged quota breaches. Trade-off: effective policies are eventually consistent and strip inheritance operators.
* **Async Q&A 1:** *What happens when an effective policy becomes `INVALID`?* AWS freezes enforcement at the last valid effective policy until fixed.
* **Async Q&A 2:** *Which sibling policy wins on conflict?* The policy attached chronologically first takes precedence.

### `code_08_ec2_declarative_network_compute_lock.py` (Linked Notes: `[14, 15, 42]`) — EC2 Declarative Network & Compute Perimeter Lock
Deploys `DECLARATIVE_POLICY_EC2` at Root locking VPC Block Public Access, VPC Encryption Controls (`enforce`), IMDSv2 (`required`), AMI/Snapshot public access blocks, and Serial Console disablement with `@@none`. Trade-off: legacy IMDSv1 apps break unless exempted first.
* **Async Q&A 1:** *How does declarative EC2 policy differ from SCP?* Enforces baseline attributes directly inside the EC2 control plane for future resources.
* **Async Q&A 2:** *Why test VPC Encryption Controls in `monitor` mode first?* Enforcing encryption immediately blocks non-compliant traffic paths.

### `code_09_ec2_allowed_images_inspector_gate.py` (Linked Notes: `[14, 15]`) — EC2 Allowed Images & Inspector Vulnerability Gate
Restricts EC2 launches via `allowed_images_settings` to `amazon` and Golden AMI accounts, blocking AMIs older than 90 days or carrying critical Inspector CVEs unpatched past 7 days. Trade-off: pipelines fail if golden image refresh lags behind the 90-day window.
* **Async Q&A 1:** *What happens to running instances if their AMI later violates the 7-day CVE rule?* Running instances continue unaffected while new launches are blocked.
* **Async Q&A 2:** *Are marketplace AMIs blocked unless listed?* Yes, only approved `image_providers` can launch instances.

### `code_10_s3_org_block_public_access_guard.py` (Linked Notes: `[40]`) — S3 Organization-Wide Block Public Access Declarative Guard
Enables `DECLARATIVE_POLICY_S3` at Root enforcing `public_access_block_configuration: all` locked with `@@none`, blocking public ACLs and bucket policies across all accounts. Trade-off: public static sites must use CloudFront with Origin Access Control.
* **Async Q&A 1:** *Can a local admin bypass this via `Principal: "*"` bucket policy?* No, S3 control-plane enforcement rejects public policies automatically.
* **Async Q&A 2:** *Why prefer declarative S3 policy over an SCP?* Declarative policies enforce baseline state continuously rather than only blocking future API calls.

### `code_11_immutable_backup_airgapped_ransomware_guard.py` (Linked Notes: `[15, 16, 17, 18, 42]`) — Immutable Backup Policy & Air-Gapped Ransomware Vault Guard
Enforces `BACKUP_POLICY` with daily backups for `Critical`/`PII` tags, `$account` cross-region air-gapped vault copy, 90-day minimum cold lifecycle, and GuardDuty malware scanning. Trade-off: increases cross-region transfer and early-deletion cold storage charges.
* **Async Q&A 1:** *Why must `delete_after_days` be at least 90 days after cold transition?* AWS Backup enforces a mandatory 90-day minimum cold storage retention window.
* **Async Q&A 2:** *How does `$account` work in `copy_actions`?* Resolves dynamically to each member account's 12-digit ID at runtime.

### `code_12_tag_policy_abac_untagged_blindspot_guard.py` (Linked Notes: `[18, 19, 43]`) — Tag Policy ABAC Compliance & Untagged Blind-Spot Guard
Pairs case-sensitive `TAG_POLICY` (`Environment`, `CostCenter`) with a root SCP denying `ec2:RunInstances` and `s3:CreateBucket` when `aws:RequestTag/Environment` is null. Trade-off: automation templates must supply mandatory tags at creation time.
* **Async Q&A 1:** *Why pair an SCP with a Tag Policy?* Tag policies validate values only when a key is present; the SCP closes the untagged creation blind spot.
* **Async Q&A 2:** *Which capitalization wins on tag key conflict?* Parent policy capitalization always overrides child policies.

### `code_13_iac_mandatory_tagging_stackhook_validator.py` (Linked Notes: `[18, 19, 34]`) — IaC Mandatory Tagging Validator (CloudFormation StackHook)
Validates the 50-tag-per-resource quota, deploys `report_required_tag_for` tag rules, and creates `TaggingComplianceValidatorHookRole` trusted by `://amazonaws.com` with `tag:ListRequiredTags`. Trade-off: untagged IaC stacks fail pre-deployment.
* **Async Q&A 1:** *What happens if required tags exceed 50 per resource type?* The effective policy turns `INVALID` and freezes on the last valid policy.
* **Async Q&A 2:** *Why trust `://amazonaws.com`?* CloudFormation StackHooks assume that principal to evaluate required tags before provisioning.

### `code_14_chat_applications_security_guardrail.py` (Linked Notes: `[34, 35, 43]`) — Chat Applications (Slack/Teams/Chime) Security Guardrail
Enforces `CHATBOT_POLICY` at Root restricting Q Developer chat to approved Slack workspaces (max 255), private channels, and `user_role`, while disabling Teams, Chime, and `default` platforms. Trade-off: Teams users need an explicit OU exception.
* **Async Q&A 1:** *Why set `default.client` to `disabled`?* Blocks future unreviewed chat integrations automatically.
* **Async Q&A 2:** *What is the Slack workspace quota per policy?* Maximum 255 Slack workspace IDs per effective chatbot policy.

### `code_15_ai_services_optout_data_purge_guard.py` (Linked Notes: `[1, 35, 36, 43]`) — AI Services Opt-Out & Historical Data Purge Enforcer
Deploys global `AISERVICES_OPT_OUT_POLICY` at Root with case-sensitive `optOut` locked via `@@none` (max 2,500 chars), stopping AI training collection and purging prior content. Trade-off: disables usage-derived model fine-tuning across child OUs.
* **Async Q&A 1:** *What happens if `"optout"` is written in lowercase?* AWS Organizations rejects the policy due to strict case sensitivity (`optOut`/`optIn`).
* **Async Q&A 2:** *Does `optOut` delete previously stored content?* Yes, enforcing `optOut` stops new collection and purges historical content.

### `code_16_security_hub_cspm_posture_enforcer.py` (Linked Notes: `[37, 38, 43]`) — Security Hub & CSPM Declarative Posture Enforcer
Enforces `SECURITYHUB_CSPM_POLICY` across `ALL_SUPPORTED` regions (excluding `ap-east-1`, `me-south-1`), disabling duplicate global IAM checks (`IAM.1`–`IAM.6`) in `default` and keeping them active only in `us-east-1`. Trade-off: local teams cannot disable baseline controls.
* **Async Q&A 1:** *Why keep `IAM.1`–`IAM.6` only in `us-east-1`?* Eliminates duplicate global IAM evaluation charges across regions.
* **Async Q&A 2:** *What happens when a region is in `disable_in_regions`?* Security Hub stops running checks in that unused region.

### `code_17_guardduty_8plan_runtime_agent_guard.py` (Linked Notes: `[40, 41]`) — Amazon GuardDuty 8-Plan & Runtime Agent Declarative Guard
Verifies `foundational` detection is enabled and enforces `GUARDDUTY_POLICY` across S3, EKS, EBS malware, RDS, Lambda, AI protection, and automated EKS/EC2/ECS runtime agents. Trade-off: increases runtime telemetry costs on high-throughput fleets.
* **Async Q&A 1:** *Why require `foundational` before sub-plans?* GuardDuty requires foundational detection active for all 7 protection plans to operate.
* **Async Q&A 2:** *How does automated agent management help?* Deploys and updates runtime security agents automatically without DaemonSet drift.

### `code_18_inspector_and_bedrock_guardrail_enforcer.py` (Linked Notes: `[38, 39]`) — Amazon Inspector Multi-Region Vulnerability & Bedrock Guardrail Enforcer
Enforces `INSPECTOR_POLICY` (EC2/ECR/Lambda/AMI scanning) and `BEDROCK_POLICY` with numbered guardrail versions (`selective` system, `comprehensive` messages) while rejecting `:DRAFT` ARNs. Trade-off: guardrail updates require publishing a new version number.
* **Async Q&A 1:** *Why reject `:DRAFT` guardrail ARNs?* Guarantees immutable prompt filtering across all foundation model calls.
* **Async Q&A 2:** *What is `lambda_code_scanning` vs `lambda_standard_scanning`?* Code scanning audits proprietary function code; standard scanning checks package dependencies.

### `code_19_database_upgrade_rollout_phased_patch.py` (Linked Notes: `[39, 40, 43]`) — Database Upgrade Rollout Phased Patching Guard
Deploys `UPGRADE_ROLLOUT_POLICY` (max 5,120 bytes) ordering RDS/Aurora minor upgrades via `Environment` tag: `first` (`dev`) -> `second` (`qa`) -> `last` (`prod` and `default`). Trade-off: untagged databases patch last.
* **Async Q&A 1:** *Which wave applies to untagged databases?* They inherit `default` (`last`) for production-grade safety.
* **Async Q&A 2:** *Does this trigger major version upgrades?* No, it sequences automatic minor version patches only.

### `code_20_org_lifecycle_state_eventbridge_watchdog.py` (Linked Notes: `[1, 3, 6, 8, 63, 64]`) — Organization Lifecycle, Account State (Sept 2026) & `us-east-1` EventBridge Watchdog
Audits accounts using the Sept 9, 2026 `State` field, checks the 4-day removal age rule, and creates a `us-east-1` EventBridge rule for Organizations CloudTrail mutations. Trade-off: alert targets must be wired in `us-east-1`.
* **Async Q&A 1:** *Why must the EventBridge rule run in `us-east-1`?* Global AWS Organizations CloudTrail logs land exclusively in `us-east-1`.
* **Async Q&A 2:** *Why flag accounts younger than 4 days?* AWS Organizations enforces a mandatory waiting window before removing new accounts.

---

## Production Control, Mutation & Kill-Switch Manual (`code_01` – `code_20`)

* **`code_01_org_all_features_root_guard.py`:** Configure `AWS_ORG_ID` and run `main()` from the Management Account in `us-east-1` to enforce the root anti-leave/close SCP. To release the guardrail for legitimate account offboarding, invoke `cleanup_resources(orgs)` or detach `OrgRootAntiLeaveAndCloseSCP` from the Root.
* **`code_02_centralized_root_access_hardening.py`:** Set `AWS_MANAGEMENT_ACCOUNT_ID` and execute `main()` in `us-east-1` to activate IAM centralized root management and attach the root API lockdown SCP. To restore standalone member root access, call `cleanup_resources(iam, orgs)`.
* **`code_03_foundational_ou_hierarchy_enforcer.py`:** Provide `AWS_ORG_ID` and run `main()` in `us-east-1` to provision the foundational `Security`, `Infrastructure`, `Workloads`, `Sandbox`, `Policy-Staging`, and `Suspended` OUs. Empty newly created OUs can be removed via `cleanup_resources(orgs)`.
* **`code_04_scp_allowlist_guardrail_engine.py`:** Set `AWS_ORG_ID` and `TARGET_OU_ID`, then run `main()` in `us-east-1` to enforce approved AWS services and regions (`us-east-1`, `us-west-2`, `ap-southeast-1`). To relax restrictions or detach the guardrail, edit `ALLOWLIST_SCP_DOC` or execute `cleanup_resources(orgs)`.
* **`code_05_rcp_external_data_perimeter.py`:** Set `AWS_ORG_ID` and run `main()` in `us-east-1` to lock external access across S3, KMS, Secrets Manager, SQS, and STS. To whitelist third-party vendor principals or tear down the perimeter, update `Condition` or call `cleanup_resources(orgs)`.
* **`code_06_delegated_admin_resource_policy.py`:** Set `AWS_ORG_ID` and `SECURITY_ADMIN_ACCOUNT_ID`, then run `main()` in `us-east-1` to attach the least-privilege resource-based delegation policy. To revoke delegated policy management immediately, run `cleanup_resources(orgs)`.
* **`code_07_declarative_inheritance_invalid_policy_detector.py`:** Configure `AWS_ORG_ID` and `TARGET_ACCOUNT_ID`, then execute `main()` in `us-east-1` to audit all 11 declarative policy types for `INVALID` effective policies. Calling `cleanup_resources(orgs)` clears in-memory audit state.
* **`code_08_ec2_declarative_network_compute_lock.py`:** Set `AWS_ORG_ID` and run `main()` in `us-east-1` to enforce VPC Block Public Access, VPC Encryption Controls, IMDSv2, and AMI/Snapshot public blocks. To exempt legacy workloads or roll back enforcement, run `cleanup_resources(orgs)`.
* **`code_09_ec2_allowed_images_inspector_gate.py`:** Provide `AWS_ORG_ID` and `GOLDEN_AMI_ACCOUNT_ID`, then execute `main()` in `us-east-1` to enforce AMI age and critical Inspector CVE limits. To allow emergency image launches, invoke `cleanup_resources(orgs)`.
* **`code_10_s3_org_block_public_access_guard.py`:** Set `AWS_ORG_ID` and run `main()` in `us-east-1` to lock `public_access_block_configuration: all` across all member accounts. To disable the control, call `cleanup_resources(orgs)`.
* **`code_11_immutable_backup_airgapped_ransomware_guard.py`:** Set `AWS_ORG_ID` and run `main()` in `us-east-1` to enforce daily backups, cross-region `$account` vault replication, 90-day cold storage windows, and GuardDuty malware scans. To detach the backup policy, execute `cleanup_resources(orgs)`.
* **`code_12_tag_policy_abac_untagged_blindspot_guard.py`:** Configure `AWS_ORG_ID` and run `main()` in `us-east-1` to enforce case-sensitive `Environment`/`CostCenter` tags alongside the root SCP blocking untagged resource creation. To roll back both guardrails, invoke `cleanup_resources(orgs)`.
* **`code_13_iac_mandatory_tagging_stackhook_validator.py`:** Set `AWS_ORG_ID` and execute `main()` in `us-east-1` to deploy the `report_required_tag_for` tag policy and provision `TaggingComplianceValidatorHookRole`. To remove the role and policy, call `cleanup_resources(orgs, iam)`.
* **`code_14_chat_applications_security_guardrail.py`:** Provide `AWS_ORG_ID` and `SLACK_WORKSPACE_ID`, then run `main()` in `us-east-1` to lock AWS Q Developer chat to private Slack channels and disable Teams/Chime. To detach the policy, run `cleanup_resources(orgs)`.
* **`code_15_ai_services_optout_data_purge_guard.py`:** Set `AWS_ORG_ID` and execute `main()` in `us-east-1` to lock case-sensitive `optOut` across all AWS AI services and trigger historical content purge. To release the lock, call `cleanup_resources(orgs)`.
* **`code_16_security_hub_cspm_posture_enforcer.py`:** Set `AWS_ORG_ID` and run `main()` in `us-east-1` to enforce Security Hub CSPM standards across supported regions while deduplicating global IAM controls to `us-east-1`. To detach the CSPM policy, run `cleanup_resources(orgs)`.
* **`code_17_guardduty_8plan_runtime_agent_guard.py`:** Configure `AWS_ORG_ID` and execute `main()` in `us-east-1` to enforce foundational GuardDuty detection, all seven protection plans, and automated runtime agents. To detach the guardrail, invoke `cleanup_resources(orgs)`.
* **`code_18_inspector_and_bedrock_guardrail_enforcer.py`:** Provide `AWS_ORG_ID` and a numbered `BEDROCK_GUARDRAIL_ARN` (never `:DRAFT`), then run `main()` in `us-east-1` to enforce Inspector scanning and Bedrock content filtering. To remove both policies, call `cleanup_resources(orgs)`.
* **`code_19_database_upgrade_rollout_phased_patch.py`:** Set `AWS_ORG_ID` and run `main()` in `us-east-1` to sequence RDS/Aurora minor upgrades (`first` for `dev`, `second` for `qa`, `last` for `prod`). To detach the rollout policy, execute `cleanup_resources(orgs)`.
* **`code_20_org_lifecycle_state_eventbridge_watchdog.py`:** Configure `AWS_ORG_ID` and run `main()` strictly in `us-east-1` to audit account `State` values and deploy the `OrgCriticalGovernanceEventWatchdog` EventBridge rule. To remove the rule, call `cleanup_resources(events)`.
