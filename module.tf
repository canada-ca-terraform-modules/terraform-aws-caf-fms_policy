## One Firewall Manager policy. Its scope is the organizational units of a `default` policy or the accounts of a `custom` one,
## and the tags in resource_tags choose which resources it evaluates (see the README, Scope of a policy).
resource "aws_fms_policy" "this" {
  name        = local.fms-policy-name
  description = try(local.p.description, null)
  region      = try(local.p.region, null)

  resource_type      = local.resource-type
  resource_type_list = local.resource-type-list

  exclude_resource_tags         = local.exclude-tags
  resource_tags                 = length(local.tag-map) > 0 ? local.tag-map : null
  resource_tag_logical_operator = try(local.p.resource_tag_logical_operator, null)

  remediation_enabled                = try(local.p.remediation_enabled, null) == true
  delete_all_policy_resources        = try(local.p.delete_all_policy_resources, null)
  delete_unused_fm_managed_resources = try(local.p.delete_unused_fm_managed_resources, null)

  resource_set_ids = length(local.resource-set-ids) > 0 ? local.resource-set-ids : null

  # Tags - Merging tags provided by ESLZ with tags provided by the user. Name is last so the naming standard wins.
  tags = merge(var.tags, try(local.p.tags, {}), local.module_tag, { Name = local.fms-policy-name })

  dynamic "include_map" {
    for_each = length(local.ou-ids) + length(local.account-ids) > 0 ? [1] : []
    content {
      orgunit = length(local.ou-ids) > 0 ? toset(local.ou-ids) : null
      account = length(local.account-ids) > 0 ? toset(local.account-ids) : null
    }
  }

  dynamic "exclude_map" {
    for_each = length(try(local.p.exclude_ou_ids, [])) + length(try(local.p.exclude_account_ids, [])) > 0 ? [1] : []
    content {
      orgunit = length(try(local.p.exclude_ou_ids, [])) > 0 ? toset(local.p.exclude_ou_ids) : null
      account = length(try(local.p.exclude_account_ids, [])) > 0 ? toset(local.p.exclude_account_ids) : null
    }
  }

  security_service_policy_data {
    type                 = local.service-type
    managed_service_data = local.managed-service-data

    dynamic "policy_option" {
      for_each = try(local.service.policy_option, null) != null ? [local.service.policy_option] : []
      iterator = option
      content {
        dynamic "network_firewall_policy" {
          for_each = try(option.value.network_firewall_policy, null) != null ? [option.value.network_firewall_policy] : []
          content {
            firewall_deployment_model = try(network_firewall_policy.value.firewall_deployment_model, null)
          }
        }

        dynamic "third_party_firewall_policy" {
          for_each = try(option.value.third_party_firewall_policy, null) != null ? [option.value.third_party_firewall_policy] : []
          content {
            firewall_deployment_model = try(third_party_firewall_policy.value.firewall_deployment_model, null)
          }
        }

        dynamic "network_acl_common_policy" {
          for_each = try(option.value.network_acl_common_policy, null) != null ? [option.value.network_acl_common_policy] : []
          iterator = acl
          content {
            dynamic "network_acl_entry_set" {
              for_each = try(acl.value.network_acl_entry_set, null) != null ? [acl.value.network_acl_entry_set] : []
              iterator = entry_set
              content {
                force_remediate_for_first_entries = entry_set.value.force_remediate_for_first_entries
                force_remediate_for_last_entries  = entry_set.value.force_remediate_for_last_entries

                dynamic "first_entry" {
                  for_each = try(entry_set.value.first_entry, [])
                  iterator = entry
                  content {
                    egress          = entry.value.egress
                    protocol        = entry.value.protocol
                    rule_action     = entry.value.rule_action
                    cidr_block      = try(entry.value.cidr_block, null)
                    ipv6_cidr_block = try(entry.value.ipv6_cidr_block, null)

                    dynamic "port_range" {
                      for_each = try(entry.value.port_range, null) != null ? [entry.value.port_range] : []
                      content {
                        from = try(port_range.value.from, null)
                        to   = try(port_range.value.to, null)
                      }
                    }

                    dynamic "icmp_type_code" {
                      for_each = try(entry.value.icmp_type_code, null) != null ? [entry.value.icmp_type_code] : []
                      content {
                        code = try(icmp_type_code.value.code, null)
                        type = try(icmp_type_code.value.type, null)
                      }
                    }
                  }
                }

                dynamic "last_entry" {
                  for_each = try(entry_set.value.last_entry, [])
                  iterator = entry
                  content {
                    egress          = entry.value.egress
                    protocol        = entry.value.protocol
                    rule_action     = entry.value.rule_action
                    cidr_block      = try(entry.value.cidr_block, null)
                    ipv6_cidr_block = try(entry.value.ipv6_cidr_block, null)

                    dynamic "port_range" {
                      for_each = try(entry.value.port_range, null) != null ? [entry.value.port_range] : []
                      content {
                        from = try(port_range.value.from, null)
                        to   = try(port_range.value.to, null)
                      }
                    }

                    dynamic "icmp_type_code" {
                      for_each = try(entry.value.icmp_type_code, null) != null ? [entry.value.icmp_type_code] : []
                      content {
                        code = try(icmp_type_code.value.code, null)
                        type = try(icmp_type_code.value.type, null)
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }

  lifecycle {
    precondition {
      condition     = local.check.kind
      error_message = "fms_policy.kind must be \"default\" (scoped to organizational units) or \"custom\" (scoped to accounts)."
    }
    precondition {
      condition     = local.check.default-form
      error_message = "A default policy is scoped in exactly one of two ways: fms_policy.ou_ids (it applies to those organizational units only) or fms_policy.exclude_ou_ids and exclude_account_ids (it applies to every account of the organization except those). Firewall Manager ignores the exclusions when there are inclusions, so the two cannot be combined, and a default policy with neither would cover the whole organization."
    }
    precondition {
      condition     = local.check.custom-acct
      error_message = "A custom policy needs at least one account: set fms_policy.account_ids."
    }
    precondition {
      condition     = local.check.default-scope && local.check.custom-scope
      error_message = "A default policy takes no account_ids, and a custom policy is scoped by fms_policy.account_ids alone: it takes no ou_ids, exclude_ou_ids or exclude_account_ids (Firewall Manager ignores exclusions next to inclusions)."
    }
    precondition {
      condition     = local.check.ou-format
      error_message = "Every fms_policy.ou_ids and exclude_ou_ids entry must be an organizational unit ID (ou-xxxx-xxxxxxxx) or a root ID (r-xxxx)."
    }
    precondition {
      condition     = local.check.acct-format
      error_message = "Every fms_policy.account_ids and exclude_account_ids entry must be a 12-digit account ID."
    }
    precondition {
      condition     = local.check.exclude-bool && local.check.operator
      error_message = "fms_policy.exclude_resource_tags must be a bool and fms_policy.resource_tag_logical_operator \"AND\" or \"OR\"."
    }
    precondition {
      condition     = local.check.custom-tags
      error_message = "A custom policy evaluates the resources that carry its tags: set fms_policy.resource_tags (at least one tag) and leave exclude_resource_tags false."
    }
    precondition {
      condition     = local.check.default-excl
      error_message = "A default policy takes resource_tags only to leave resources out: set fms_policy.exclude_resource_tags = true with them."
    }
    precondition {
      condition     = local.check.default-or
      error_message = "A default policy that excludes by several tags must set fms_policy.resource_tag_logical_operator = \"OR\", so that a resource carrying any one of them is left out (with AND it would need all of them)."
    }
    precondition {
      condition     = local.check.type-conflict
      error_message = "Set fms_policy.resource_type or fms_policy.resource_type_list, not both."
    }
    precondition {
      condition     = local.type-given
      error_message = "The policy needs a resource type: set fms_policy.resource_type, fms_policy.resource_type_list or a structured fms_policy.resource (cloudfront, api or alb)."
    }
    precondition {
      condition     = local.check.type-matches
      error_message = "The resource type of a structured fms_policy.resource must be among fms_policy.resource_type / resource_type_list: cloudfront is AWS::CloudFront::Distribution, api is AWS::ApiGateway::Stage and alb is AWS::ElasticLoadBalancingV2::LoadBalancer."
    }
    precondition {
      condition     = local.check.resource-key
      error_message = "fms_policy.resource must be one of cloudfront, api or alb."
    }
    precondition {
      condition     = local.check.region
      error_message = "A structured name needs fms_policy.region to be one of ca-central-1, ca-west-1 or us-east-1 (us-east-1 is named global)."
    }
    precondition {
      condition     = local.check.profile
      error_message = "A structured name needs fms_policy.profile to be p3 or p6."
    }
    precondition {
      condition     = local.check.environment
      error_message = "A structured name needs fms_policy.environment to be prod or nonprod."
    }
    precondition {
      condition     = local.check.account
      error_message = "A structured name of a custom policy needs fms_policy.account, a 12-digit account number."
    }
    precondition {
      condition     = local.check.app
      error_message = "A structured name of a custom policy needs fms_policy.app, an application name with at least one letter or digit."
    }
    precondition {
      condition     = local.check.fallback
      error_message = "A policy with neither fms_policy.name nor fms_policy.resource is named <env>-<userDefinedString>: set both variables."
    }
    precondition {
      condition     = local.check.name
      error_message = "The policy name is empty: set fms_policy.name, a structured fms_policy.resource, or env and userDefinedString."
    }
    precondition {
      condition     = local.check.service-type
      error_message = "fms_policy.security_service.type must be one of WAF, WAFV2, SHIELD_ADVANCED, SECURITY_GROUPS_COMMON, SECURITY_GROUPS_CONTENT_AUDIT, SECURITY_GROUPS_USAGE_AUDIT, NETWORK_FIREWALL, DNS_FIREWALL, THIRD_PARTY_FIREWALL, IMPORT_NETWORK_FIREWALL or NETWORK_ACL_COMMON."
    }
    precondition {
      condition     = local.check.builder-single && local.check.builder-matches
      error_message = "Set one of security_service.wafv2 (type WAFV2), security_service.shield_advanced (type SHIELD_ADVANCED) or security_service.managed_service_data; they are exclusive."
    }
    precondition {
      condition     = local.check.wafv2-data
      error_message = "A WAFV2 policy needs security_service.wafv2 (or a raw security_service.managed_service_data)."
    }
    precondition {
      condition     = local.check.no-logging
      error_message = "The WAFV2 policy data must not carry a loggingConfiguration: the logging of the web ACLs that Firewall Manager creates is not configured through the policy."
    }
    precondition {
      condition     = local.check.default-action
      error_message = "security_service.wafv2.default_action must be ALLOW or BLOCK; there is no default."
    }
    precondition {
      condition     = local.check.override
      error_message = "Every rule group of security_service.wafv2 needs override_action COUNT (record without blocking) or NONE (enforce the native actions of the rules)."
    }
    precondition {
      condition     = local.check.identifier
      error_message = "Every rule group of security_service.wafv2 takes exactly one identifier: a managed rule group (vendor and name, optionally version) or a rule_group_arn."
    }
    precondition {
      condition     = local.check.priority-all && local.check.priority-num && local.check.priority-unique
      error_message = "Within pre_process_rule_groups, and within post_process_rule_groups, `priority` is set on every entry or on none, is a whole number of 0 or more and is unique."
    }
    precondition {
      condition     = local.check.action-overrides
      error_message = "A rule_action_overrides value must be one of allow, block, count, captcha or challenge."
    }
    precondition {
      condition     = local.check.shield-status && local.check.shield-action
      error_message = "security_service.shield_advanced.automatic_response_status must be ENABLED, DISABLED or IGNORED, and automatic_response_action (BLOCK or COUNT) is required with ENABLED and not allowed otherwise."
    }
    precondition {
      condition     = local.check.shield-types
      error_message = "The automatic application-layer response of Shield Advanced applies to AWS::CloudFront::Distribution and AWS::ElasticLoadBalancingV2::LoadBalancer only."
    }
    precondition {
      condition     = local.check.set-types && local.check.set-names && local.check.set-keys
      error_message = "Every fms_policy.resource_sets entry needs a non-empty resource_type_list and a name of 1 to 128 characters, and fms_policy.resource_set_keys must name entries of resource_sets."
    }
  }
}
