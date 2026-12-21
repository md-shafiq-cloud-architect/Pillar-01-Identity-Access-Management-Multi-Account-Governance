![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-06: AWS Control Tower User Guide — Architect X-Ray

### code_01_ct_prelaunch_validator.py — Linked Notes: `[1, 2, 12, 21, 22, 30]`
Blocks Control Tower landing zone launch failures caused by pre-existing AWS Config trusted access, orphaned configuration recorders, or disabled regional STS endpoints. Trade-off: extra pre-flight verification step avoids a 30-minute failed rollout. Q&A: Disable Config trusted access in Organizations before launch; inactive regional STS halts cross-account StackSet role assumption.

### code_02_lz_v4_manifest_builder.py — Linked Notes: `[3, 4, 6, 7, 32]`
Builds and validates Landing Zone 4.0 manifest JSON while enforcing config.enabled dependencies and blocking the reserved aws-controltower- bucket prefix. Trade-off: strict pre-launch schema validation prevents API rejection. Q&A: LZ 4.0 removed organizationStructure and made enabled boolean flags mandatory.

### code_03_ct_kms_confused_deputy_guard.py — Linked Notes: `[2, 7, 25]`
Provisions or validates a single-region symmetric KMS CMK hardened with aws:SourceArn and aws:SourceAccount conditions against confused deputy attacks. Trade-off: strict single-region key policy scoping. Q&A: Multi-region and asymmetric KMS keys are unsupported by Control Tower.

### code_04_ct_service_roles_guard.py — Linked Notes: `[2, 3, 6, 11, 23, 24]`
Audits AWSControlTowerAdmin, AWSControlTowerCloudTrailRole, and AWSControlTowerStackSetRole inside /service-role/ for valid trust policies and managed/inline permissions. Trade-off: strict path enforcement prevents mid-setup API failures. Q&A: LZ 4.0 uses AWSControlTowerCloudTrailRolePolicy managed policy.

### code_05_control_catalog_region_intersection.py — Linked Notes: `[5, 6, 24, 32]`
Calculates exact active guardrail regions by intersecting GovernedRegions with DeployableRegions from AWS Control Catalog. Trade-off: extra catalog lookups prevent false compliance assumptions in new regions. Q&A: Global SCP controls apply everywhere; regional detective/proactive controls run only in the intersection.

### code_06_region_deny_mixed_governance_guard.py — Linked Notes: `[1, 7, 11, 12, 34]`
Detects mixed governance drift when governed regions change without re-registering OUs, and validates AWS-GR_REGION_DENY and CT.MULTISERVICE.PV.1 ARNs. Trade-off: baseline status polling avoids FAILED_TO_ENABLE errors. Q&A: IAM, Organizations, and the Home Region remain exempt from Region Deny.

### code_07_control_concurrency_queue_manager.py — Linked Notes: `[5, 6, 24, 32]`
Batches guardrail enablement calls to respect Control Tower's 100-queued and 10-active IN_PROGRESS operation limits. Trade-off: active-slot polling prevents API throttling and dropped requests. Q&A: Max 100 controls queued concurrently, 10 active at once.

### code_08_inheritance_drift_orphan_cleaner.py — Linked Notes: `[2, 14, 15, 20, 32]`
Scans child accounts with includeChildren=True to find drifted detective/proactive controls left behind after OU moves with auto-enrollment off, and disables them via DisableControl. Trade-off: explicit child scan clears lingering rules that Re-register OU misses.

### code_09_nested_ou_quota_calculator.py — Linked Notes: `[5, 6, 12, 21, 33]`
Audits nested OU depth (max 5 levels under Root), attached SCPs (max 10 per OU), and the Accounts x GovernedRegions <= 150,000 capacity limit. Trade-off: pre-expansion quota checks prevent sudden scaling blocks.

### code_10_service_catalog_account_provisioner.py — Linked Notes: `[5, 12, 13, 30]`
Enforces Account Factory's 5-concurrent-provisioning cap and builds validated Service Catalog ProvisionProduct payloads with OUName (ou-xxxx) formatting. Trade-off: upfront slot check prevents mid-flight account vending failures.

### code_11_existing_account_enrollment_validator.py — Linked Notes: `[2, 14, 15, 22, 30]`
Assumes AWSControlTowerExecution in existing accounts to scan governed regions for legacy Config recorders or delivery channels before enrollment. Trade-off: cross-account pre-check prevents partial enrollment failures.

### code_12_suspended_account_safe_close_guard.py — Linked Notes: `[5, 13, 15, 30]`
Blocks Organizations CloseAccount if active Control Tower baselines exist, preventing a 90-day SUSPENDED deadlock that blocks Re-register OU across the parent OU. Trade-off: mandatory unenrollment before closure.

### code_13_account_factory_vpc_cidr_guard.py — Linked Notes: `[11, 15, 29]`
Rejects default 172.31.0.0/16 CIDR ranges and checks proposed VPC CIDRs against RFC1918/CGNAT supernets and existing ranges. Trade-off: strict CIDR allocation avoids VPC peering and Transit Gateway overlaps.

### code_14_afc_blueprint_hub_guard.py — Linked Notes: `[15, 16, 24, 33]`
Verifies AWSControlTowerBlueprintAccess trust policies in the AFC hub account, flags deprecated TERRAFORM_OPEN_SOURCE products, and detects TAINTED blueprints. Trade-off: hub catalog auditing keeps self-service blueprints healthy.

### code_15_cfct_manifest_v2_alfred_validator.py — Linked Notes: `[8, 9, 10, 33]`
Validates CfCT 2021-03-15 manifests, blocks 2020-01-01 schemas, enforces OU-only targeting for SCP/RCP, and verifies alfred_ssm parameters. Trade-off: pre-commit manifest linting prevents CodePipeline failures.

### code_16_aft_step_functions_plan_trigger.py — Linked Notes: `[16, 17, 18, 19, 32]`
Invokes aft-invoke-customizations Step Functions with the 5-account plan_only cap and provisioning_bootstrap bypass option. Trade-off: capped preview runs provide safe Terraform dry-run visibility.

### code_17_audit_cross_account_privatelink_guard.py — Linked Notes: `[1, 11, 13]`
Enforces aws:PrincipalOrgID on audit roles and verifies active com.amazonaws.<region>.controltower PrivateLink interface endpoints. Trade-off: VPC endpoints eliminate public internet exposure and NAT egress costs.

### code_18_lz4_split_logging_s3_guard.py — Linked Notes: `[6, 12, 13, 25, 32, 33]`
Validates LZ 4.0 custom logging S3 bucket rules (non-management account, home region) and generates aws:SecureTransport and aws:SourceOrgID bucket policies. Trade-off: explicit policy hardening on custom buckets.

### code_19_ct_backup_baseline_governance.py — Linked Notes: `[28, 31, 33]`
Enforces bottom-up child-before-parent BackupBaseline deactivation and audits aws-control-tower-backup* tag keys. Trade-off: strict removal order prevents out-of-order teardown failures.

### code_20_governance_drift_auto_remediator.py — Linked Notes: `[3, 6, 8, 19, 20, 33]`
Scans enabled baselines and controls for DRIFTED status and executes ResetEnabledBaseline and ResetEnabledControl API calls. Trade-off: automated reset restores compliance without manual console hunting.

### code_21_lifecycle_event_retry_dedup_guard.py — Linked Notes: `[26, 27, 28]`
Parses EventBridge lifecycle events including retry-induced UpdateManagedAccount alongside CreateManagedAccount and PrecheckOrganizationalUnit failures. Trade-off: dual-event handling avoids dropped post-provisioning triggers.

### code_22_decommission_precheck_orphan_scanner.py — Linked Notes: `[28, 29, 36]`
Blocks DeleteLandingZone while BackupBaseline is active and scans post-decommission environments for leftover StackSets, guardrail SCPs, and EventBridge rules. Trade-off: clean teardown without regional conflicts.

## Part 2: Production Control, Mutation & Kill-Switch Manual

### code_01_ct_prelaunch_validator.py
Configure AWS_ACCOUNT_ID before running run_prelaunch_guard(). Temporary /ct/prelaunch/audit-lock SSM parameter is deleted automatically inside cleanup_resources().

### code_02_lz_v4_manifest_builder.py
Set AWS_ACCOUNT_ID, LOG_ARCHIVE_ID, and AUDIT_ACCOUNT_ID, then set execute_launch=True in validate_and_stage_manifest() to trigger CreateLandingZone. Staged SSM keys are removed by cleanup_resources().

### code_03_ct_kms_confused_deputy_guard.py
Set AWS_ACCOUNT_ID and AWS_REGION, and pass dry_run=False to provision_ct_cmk() to create a hardened single-region symmetric KMS key. cleanup_resources() schedules key deletion with a 7-day waiting period.

### code_04_ct_service_roles_guard.py
Set AWS_ACCOUNT_ID and AWS_REGION and run audit_service_roles() to validate the three /service-role/ IAM roles. Operates in read-only audit mode with zero live mutations.

### code_05_control_catalog_region_intersection.py
Set AWS_ACCOUNT_ID and update GOVERNED_REGIONS before calling audit_enabled_control_targets(enabled_control_arn). Read-only control catalog scanner requiring no teardown.

### code_06_region_deny_mixed_governance_guard.py
Set AWS_ACCOUNT_ID and run check_mixed_governance_drift() after modifying governedRegions. If out-of-sync OUs appear, re-register them via Control Tower console or ResetEnabledBaseline API.

### code_07_control_concurrency_queue_manager.py
Set AWS_ACCOUNT_ID and pass dry_run=False with up to 100 control ARNs to queue_controls_with_concurrency_guard(). cleanup_resources() calls disable_control in reverse order for immediate rollback.

### code_08_inheritance_drift_orphan_cleaner.py
Set AWS_ACCOUNT_ID and pass execute_disable=True to remediate_orphan_controls() to remove orphaned controls from moved child accounts. Always review dry-run output first.

### code_09_nested_ou_quota_calculator.py
Set AWS_ACCOUNT_ID and pass target ou_id and governed_region_count into audit_ou_quotas(). Read-only Organizations API audit creating zero resources.

### code_10_service_catalog_account_provisioner.py
Set AWS_ACCOUNT_ID and pass build_provision_payload() output into servicecatalog.provision_product() after verifying check_active_provisioning_slots(). Monitor via DescribeRecord.

### code_11_existing_account_enrollment_validator.py
Set AWS_ACCOUNT_ID and pass target_account_id and regions list to audit_existing_account_readiness(). Temporary STS credentials expire automatically.

### code_12_suspended_account_safe_close_guard.py
Set AWS_ACCOUNT_ID and run verify_safe_to_close_account(account_id) before calling organizations.close_account(). Unmanage active accounts first to prevent 90-day OU locks.

### code_13_account_factory_vpc_cidr_guard.py
Set AWS_ACCOUNT_ID and pass proposed_cidr and existing_cidrs into validate_account_factory_cidr(). Offline CIDR validator requiring zero cleanup.

### code_14_afc_blueprint_hub_guard.py
Set AWS_ACCOUNT_ID and AFC_HUB_ACCOUNT_ID, then run audit_hub_blueprint_role() and scan_afc_product_types_and_taint() in the hub account. Read-only catalog check.

### code_15_cfct_manifest_v2_alfred_validator.py
Set AWS_ACCOUNT_ID and run validate_cfct_v2_manifest() and verify_alfred_ssm_parameters() in CI before pushing manifests. Read-only SSM check.

### code_16_aft_step_functions_plan_trigger.py
Set AFT_ACCOUNT_ID and pass up to 5 accounts into build_aft_invoke_payload() with plan_only=True before live applies. cleanup_resources() calls stop_execution() to abort runs.

### code_17_audit_cross_account_privatelink_guard.py
Set AUDIT_ACCOUNT_ID, AWS_ORG_ID, and AWS_REGION, then run check_controltower_privatelink_endpoint() to verify private VPC endpoint connectivity. Read-only check.

### code_18_lz4_split_logging_s3_guard.py
Set AWS_ACCOUNT_ID and AWS_ORG_ID, then call validate_custom_bucket_rules() before attaching the generated bucket policy. Modifies no live S3 buckets directly.

### code_19_ct_backup_baseline_governance.py
Set AWS_ACCOUNT_ID and pass parent_ou_arn and child_ou_arns into enforce_child_before_parent_disable_order() before calling DisableBaseline. Read-only dependency guard.

### code_20_governance_drift_auto_remediator.py
Set AWS_ACCOUNT_ID, run scan_all_governance_drift(), then pass dry_run=False to execute_drift_remediation() to restore drifted baselines and controls.

### code_21_lifecycle_event_retry_dedup_guard.py
Set AWS_ACCOUNT_ID and wire parse_controltower_lifecycle_event(event) into your management account EventBridge rule target Lambda. Stateless event parser.

### code_22_decommission_precheck_orphan_scanner.py
Set AWS_ACCOUNT_ID and run verify_decommission_prerequisites() before decommissioning, followed by scan_post_decommission_orphans() afterward. Read-only audit script.
