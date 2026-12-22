# Changelog

All notable changes to this module are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This file must be updated as part of every change to this module.

## [Unreleased]

### Added

- Initial module: one `aws_fms_policy` per module instance, declared with a single `fms_policy = each.value`, and an
  optional `aws_fms_resource_set` for every entry of `fms_policy.resource_sets`, covering the `aws_fms_policy` and
  `aws_fms_resource_set` resources of aws provider 6.71.0. `aws_fms_admin_account` is excluded: delegating the Firewall
  Manager administrator role is not this module's job.
- Default policy (scoped by organizational units, `include_map.orgunit`, or by exclusions, `exclude_map`, never both because
  Firewall Manager ignores the exclusions next to inclusions) and custom policy (scoped by accounts,
  `include_map.account`); `resource_tags` and `exclude_resource_tags` are the caller's, and the module names no tag.
- WAFV2 builder for `managed_service_data` (pre and post process rule groups by managed rule group or rule group ARN,
  `COUNT` or `NONE` override action, excluded rules, rule action overrides, sampled requests, explicit default action,
  web ACL association override; it never emits `loggingConfiguration`), a Shield Advanced builder (automatic
  application-layer response), and `managed_service_data` as given for the other policy types.
- Preconditions with descriptive messages for the scope, the tags, the resource type, unique priorities within each rule
  group list, the builders, and a WAFV2 policy whose data carries a `loggingConfiguration` (rejected, also in a raw
  `managed_service_data`).
- Structured name `<name_prefix>-<resource>-<region>-<profile>-<environment>-default` (custom policy:
  `...-<account>-<app>`), `name_prefix` defaulting to `secops`, truncated to 128 characters then trimmed; a `name`
  override and the `<env>-<userDefinedString>` fallback keep their case, with the characters a policy name allows.
- Outputs `id`, `arn`, `name`, `policy_update_token`, `managed_service_data`, `resource_set_ids`, `resource_set_arns`,
  `resource_set_names` and `object` (attributes only).
