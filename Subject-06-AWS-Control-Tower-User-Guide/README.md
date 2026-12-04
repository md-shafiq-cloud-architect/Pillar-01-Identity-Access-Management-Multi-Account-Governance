# Subject-06: AWS Control Tower User Guide — Architect X-Ray

### code_01_ct_prelaunch_validator.py
Blocks Control Tower landing zone launch failures caused by pre-existing AWS Config trusted access, orphaned configuration recorders, or disabled regional STS endpoints. Trade-off: extra pre-flight verification step avoids a 30-minute failed rollout. Q&A: Disable Config trusted access in Organizations before launch; inactive regional STS halts cross-account StackSet role assumption.

### code_02_lz_v4_manifest_builder.py
Builds and validates Landing Zone 4.0 manifest JSON while enforcing config.enabled dependencies and blocking the reserved aws-controltower- bucket prefix. Trade-off: strict pre-launch schema validation prevents API rejection. Q&A: LZ 4.0 removed organizationStructure and made enabled boolean flags mandatory.

### code_03_ct_kms_confused_deputy_guard.py
Provisions or validates a single-region symmetric KMS CMK hardened with aws:SourceArn and aws:SourceAccount conditions against confused deputy attacks. Trade-off: strict single-region key policy scoping. Q&A: Multi-region and asymmetric KMS keys are unsupported by Control Tower.

### code_04_ct_service_roles_guard.py
Audits AWSControlTowerAdmin, AWSControlTowerCloudTrailRole, and AWSControlTowerStackSetRole inside /service-role/ for valid trust policies and managed/inline permissions. Trade-off: strict path enforcement prevents mid-setup API failures. Q&A: LZ 4.0 uses AWSControlTowerCloudTrailRolePolicy managed policy.

### code_05_control_catalog_region_intersection.py
Calculates exact active guardrail regions by intersecting GovernedRegions with DeployableRegions from AWS Control Catalog. Trade-off: extra catalog lookups prevent false compliance assumptions in new regions. Q&A: Global SCP controls apply everywhere; regional detective/proactive controls run only in the intersection.

### code_06_region_deny_mixed_governance_guard.py
Detects mixed governance drift when governed regions change without re-registering OUs, and validates AWS-GR_REGION_DENY and CT.MULTISERVICE.PV.1 ARNs. Trade-off: baseline status polling avoids FAILED_TO_ENABLE errors. Q&A: IAM, Organizations, and the Home Region remain exempt from Region Deny.

### code_07_control_concurrency_queue_manager.py
Batches guardrail enablement calls to respect Control Tower's 100-queued and 10-active IN_PROGRESS operation limits. Trade-off: active-slot polling prevents API throttling and dropped requests. Q&A: Max 100 controls queued concurrently, 10 active at once.

### code_08_inheritance_drift_orphan_cleaner.py
Scans child accounts with includeChildren=True to find drifted detective/proactive controls left behind after OU moves with auto-enrollment off, and disables them via DisableControl. Trade-off: explicit child scan clears lingering rules that Re-register OU misses.

### code_09_nested_ou_quota_calculator.py
Audits nested OU depth (max 5 levels under Root), attached SCPs (max 10 per OU), and the Accounts x GovernedRegions <= 150,000 capacity limit. Trade-off: pre-expansion quota checks prevent sudden scaling blocks.

### code_10_service_catalog_account_provisioner.py
Enforces Account Factory's 5-concurrent-provisioning cap and builds validated Service Catalog ProvisionProduct payloads with OUName (ou-xxxx) formatting. Trade-off: upfront slot check prevents mid-flight account vending failures.

### code_11_existing_account_enrollment_validator.py
Assumes AWSControlTowerExecution in existing accounts to scan governed regions for legacy Config recorders or delivery channels before enrollment. Trade-off: cross-account pre-check prevents partial enrollment failures.

### code_12_suspended_account_safe_close_guard.py
Blocks Organizations CloseAccount if active Control Tower baselines exist, preventing a 90-day SUSPENDED deadlock that blocks Re-register OU across the parent OU. Trade-off: mandatory unenrollment before closure.

### code_13_account_factory_vpc_cidr_guard.py
Rejects default 172.31.0.0/16 CIDR ranges and checks proposed VPC CIDRs against RFC1918/CGNAT supernets and existing ranges. Trade-off: strict CIDR allocation avoids VPC peering and Transit Gateway overlaps.

### code_14_afc_blueprint_hub_guard.py
Verifies AWSControlTowerBlueprintAccess trust policies in the AFC hub account, flags deprecated TERRAFORM_OPEN_SOURCE products, and detects TAINTED blueprints. Trade-off: hub catalog auditing keeps self-service blueprints healthy.

### code_15_cfct_manifest_v2_alfred_validator.py
Validates CfCT 2021-03-15 manifests, blocks 2020-01-01 schemas, enforces OU-only targeting for SCP/RCP, and verifies alfred_ssm parameters. Trade-off: pre-commit manifest linting prevents CodePipeline failures.

### code_16_aft_step_functions_plan_trigger.py
Invokes aft-invoke-customizations Step Functions with the 5-account plan_only cap and provisioning_bootstrap bypass option. Trade-off: capped preview runs provide safe Terraform dry-run visibility.

### code_17_audit_cross_account_privatelink_guard.py
Enforces aws:PrincipalOrgID on audit roles and verifies active com.amazonaws.<region>.controltower PrivateLink interface endpoints. Trade-off: VPC endpoints eliminate public internet exposure and NAT egress costs.

### code_18_lz4_split_logging_s3_guard.py
Validates LZ 4.0 custom logging S3 bucket rules (non-management account, home region) and generates aws:SecureTransport and aws:SourceOrgID bucket policies. Trade-off: explicit policy hardening on custom buckets.

### code_19_ct_backup_baseline_governance.py
Enforces bottom-up child-before-parent BackupBaseline deactivation and audits aws-control-tower-backup* tag keys. Trade-off: strict removal order prevents out-of-order teardown failures.

### code_20_governance_drift_auto_remediator.py
Scans enabled baselines and controls for DRIFTED status and executes ResetEnabledBaseline and ResetEnabledControl API calls. Trade-off: automated reset restores compliance without manual console hunting.

### code_21_lifecycle_event_retry_dedup_guard.py
Parses EventBridge lifecycle events including retry-induced UpdateManagedAccount alongside CreateManagedAccount and PrecheckOrganizationalUnit failures. Trade-off: dual-event handling avoids dropped post-provisioning triggers.

### code_22_decommission_precheck_orphan_scanner.py
Blocks DeleteLandingZone while BackupBaseline is active and scans post-decommission environments for leftover StackSets, guardrail SCPs, and EventBridge rules. Trade-off: clean teardown without regional conflicts.
