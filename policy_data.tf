## Builders of security_service_policy_data.managed_service_data.
## WAFV2 and SHIELD_ADVANCED are built from typed keys; any other policy type (or any option these builders do not carry)
## is given as `managed_service_data`, a JSON string or an object, which is used as is.
## The WAFV2 data never carries loggingConfiguration: the logging of the web ACLs that Firewall Manager creates is not set
## through the policy.
locals {
  service      = try(local.p.security_service, {})
  service-type = try(local.service.type, null)
  wafv2        = try(local.service.wafv2, null)
  shield       = try(local.service.shield_advanced, null)
  raw-data     = try(local.service.managed_service_data, null)

  # Rule groups are evaluated in list order, or in ascending `priority` when every entry of the list sets one.
  wafv2-stages = {
    pre  = try([for g in local.wafv2.pre_process_rule_groups : g], [])
    post = try([for g in local.wafv2.post_process_rule_groups : g], [])
  }
  wafv2-ordered = {
    for stage, groups in local.wafv2-stages : stage => [
      for k in sort([for i, g in groups : format("%012d:%06d", try(floor(tonumber(g.priority)), i), i)]) : groups[tonumber(split(":", k)[1])]
    ]
  }

  wafv2-rule-groups = {
    for stage, groups in local.wafv2-ordered : stage => [
      # Every document is built as { for k, v in {...} : k => v if v != null }: it drops the absent keys and, unlike a conditional
      # between two objects or a merge of them, keeps the type of each value (a boolean stays a JSON boolean).
      for g in groups : { for k, v in {
        ruleGroupType  = try(g.rule_group_arn, null) != null ? "RuleGroup" : "ManagedRuleGroup"
        ruleGroupArn   = try(g.rule_group_arn, null)
        overrideAction = { type = try(g.override_action, null) }
        excludeRules   = [for r in try(g.excluded_rules, []) : { name = r }]
        managedRuleGroupIdentifier = try(g.name, null) == null ? null : { for ik, iv in {
          vendorName              = try(g.vendor, null)
          managedRuleGroupName    = g.name
          versionEnabled          = try(g.version, null) != null ? true : null
          version                 = try(g.version, null)
          managedRuleGroupConfigs = try(g.configs, null)
        } : ik => iv if iv != null }
        sampledRequestsEnabled = try(g.sampled_requests_enabled, null) != null ? g.sampled_requests_enabled : true
        ruleActionOverrides    = length(try(g.rule_action_overrides, {})) > 0 ? [for n, a in g.rule_action_overrides : { name = n, actionToUse = { (lower(a)) = {} } }] : null
      } : k => v if v != null }
    ]
  }

  wafv2-data = local.wafv2 == null ? null : { for k, v in {
    type                                    = "WAFV2"
    preProcessRuleGroups                    = local.wafv2-rule-groups.pre
    postProcessRuleGroups                   = local.wafv2-rule-groups.post
    defaultAction                           = { type = try(local.wafv2.default_action, null) }
    overrideCustomerWebACLAssociation       = try(local.wafv2.override_customer_web_acl_association, null) != null ? local.wafv2.override_customer_web_acl_association : false
    sampledRequestsEnabledForDefaultActions = try(local.wafv2.sampled_requests_enabled_for_default_actions, null)
    optimizeUnassociatedWebACL              = try(local.wafv2.optimize_unassociated_web_acl, null)
  } : k => v if v != null }

  # For resource types other than a CloudFront distribution or an application load balancer, Shield Advanced takes no data.
  shield-response = try(local.shield.automatic_response_status, null) == null ? null : { for k, v in {
    automaticResponseStatus = local.shield.automatic_response_status
    automaticResponseAction = try(local.shield.automatic_response_action, null)
  } : k => v if v != null }
  shield-fields = { for k, v in {
    automaticResponseConfiguration = local.shield-response
    overrideCustomerWebaclClassic  = try(local.shield.override_customer_web_acl_classic, null)
    optimizeUnassociatedWebACL     = try(local.shield.optimize_unassociated_web_acl, null)
  } : k => v if v != null }
  shield-data = length(local.shield-fields) > 0 ? merge({ type = "SHIELD_ADVANCED" }, local.shield-fields) : null

  managed-service-data = (
    local.raw-data != null ? try(tostring(local.raw-data), jsonencode(local.raw-data)) :
    local.wafv2-data != null ? jsonencode(local.wafv2-data) :
    local.shield-data != null ? jsonencode(local.shield-data) :
    null
  )
}
