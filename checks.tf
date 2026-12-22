## Normalized inputs and the conditions the preconditions of aws_fms_policy.this check. Every read is guarded with try() so
## that a wrong shape fails the one precondition that names it, not an unrelated expression.
locals {
  p    = var.fms_policy
  kind = try(local.p.kind, null)

  ou-ids              = try(tolist(local.p.ou_ids), [])
  account-ids         = try(tolist(local.p.account_ids), [])
  exclude-ou-ids      = try(tolist(local.p.exclude_ou_ids), [])
  exclude-account-ids = try(tolist(local.p.exclude_account_ids), [])
  has-exclusions      = length(local.exclude-ou-ids) + length(local.exclude-account-ids) > 0
  tag-map             = try(tomap(local.p.resource_tags), {})
  exclude-tags        = try(local.p.exclude_resource_tags, null) == true

  resource-sets = try(local.p.resource_sets, {})

  resource-type      = try(local.p.resource_type, null) != null ? local.p.resource_type : (try(local.p.resource_type_list, null) == null ? try(local.resource-types[local.p.resource], null) : null)
  resource-type-list = try(local.p.resource_type_list, null) != null ? toset(local.p.resource_type_list) : null
  effective-types    = local.resource-type != null ? [local.resource-type] : (local.resource-type-list != null ? tolist(local.resource-type-list) : [])

  type-given    = length(local.effective-types) > 0
  service-types = ["WAF", "WAFV2", "SHIELD_ADVANCED", "SECURITY_GROUPS_COMMON", "SECURITY_GROUPS_CONTENT_AUDIT", "SECURITY_GROUPS_USAGE_AUDIT", "NETWORK_FIREWALL", "DNS_FIREWALL", "THIRD_PARTY_FIREWALL", "IMPORT_NETWORK_FIREWALL", "NETWORK_ACL_COMMON"]
  action-keys   = ["allow", "block", "count", "captcha", "challenge"]
  shield-layers = ["AWS::CloudFront::Distribution", "AWS::ElasticLoadBalancingV2::LoadBalancer"]

  wafv2-groups   = flatten(values(local.wafv2-stages))
  wafv2-priority = { for stage, groups in local.wafv2-stages : stage => [for g in groups : try(g.priority, null) if try(g.priority, null) != null] }

  check = {
    kind          = anytrue([for k in ["default", "custom"] : k == local.kind])
    default-form  = local.kind != "default" || (length(local.ou-ids) > 0) != local.has-exclusions
    custom-acct   = local.kind != "custom" || length(local.account-ids) > 0
    default-scope = local.kind != "default" || length(local.account-ids) == 0
    custom-scope  = local.kind != "custom" || (length(local.ou-ids) == 0 && !local.has-exclusions)
    ou-format     = alltrue([for o in concat(local.ou-ids, local.exclude-ou-ids) : can(regex("^(ou-[0-9a-z]{4,32}-[0-9a-z]{8,32}|r-[0-9a-z]{4,32})$", o))])
    acct-format   = alltrue([for a in concat(local.account-ids, local.exclude-account-ids) : can(regex("^[0-9]{12}$", a))])

    exclude-bool = try(local.p.exclude_resource_tags, null) == null || can(tobool(local.p.exclude_resource_tags))
    operator     = try(local.p.resource_tag_logical_operator, null) == null || anytrue([for o in ["AND", "OR"] : o == local.p.resource_tag_logical_operator])
    custom-tags  = local.kind != "custom" || (length(local.tag-map) > 0 && !local.exclude-tags)
    default-excl = local.kind != "default" || length(local.tag-map) == 0 || local.exclude-tags
    default-or   = local.kind != "default" || length(local.tag-map) < 2 || try(local.p.resource_tag_logical_operator, null) == "OR"

    type-conflict = try(local.p.resource_type, null) == null || try(local.p.resource_type_list, null) == null
    type-matches  = try(local.p.resource, null) == null || !local.type-given || contains(local.effective-types, try(local.resource-types[local.p.resource], ""))

    resource-key = try(local.p.resource, null) == null || contains(keys(local.resource-codes), try(tostring(local.p.resource), ""))
    region       = !local.structured || contains(keys(local.region-codes), try(tostring(local.p.region), ""))
    profile      = !local.structured || contains(local.profiles, try(tostring(local.p.profile), ""))
    environment  = !local.structured || contains(local.environments, try(tostring(local.p.environment), ""))
    account      = !local.structured || local.kind != "custom" || can(regex("^[0-9]{12}$", local.account != null ? local.account : ""))
    app          = !local.structured || local.kind != "custom" || local.app != ""
    fallback     = local.structured || local.fms-policy-name-custom != "" || (var.env != null && var.userDefinedString != null && local.fallback-name != "")
    name         = local.fms-policy-name != ""

    service-type    = anytrue([for t in local.service-types : t == local.service-type])
    builder-single  = (local.wafv2 != null ? 1 : 0) + (local.shield != null ? 1 : 0) + (local.raw-data != null ? 1 : 0) <= 1
    builder-matches = (local.wafv2 == null || local.service-type == "WAFV2") && (local.shield == null || local.service-type == "SHIELD_ADVANCED")
    wafv2-data      = local.service-type != "WAFV2" || local.wafv2 != null || local.raw-data != null
    no-logging      = local.service-type != "WAFV2" || !can(regex("loggingConfiguration", local.managed-service-data == null ? "" : local.managed-service-data))

    default-action = local.wafv2 == null || anytrue([for a in ["ALLOW", "BLOCK"] : a == try(local.wafv2.default_action, null)])
    override       = alltrue([for g in local.wafv2-groups : anytrue([for a in ["COUNT", "NONE"] : a == try(g.override_action, null)])])
    identifier = alltrue([
      for g in local.wafv2-groups :
      (try(g.rule_group_arn, null) != null) != (try(g.vendor, null) != null && try(g.name, null) != null)
      && (try(g.vendor, null) == null) == (try(g.name, null) == null)
      && (try(g.rule_group_arn, null) == null || (try(g.vendor, null) == null && try(g.name, null) == null && try(g.version, null) == null))
    ])
    priority-all = alltrue([for stage, groups in local.wafv2-stages : length(local.wafv2-priority[stage]) == 0 || length(local.wafv2-priority[stage]) == length(groups)])
    priority-num = alltrue([for stage, pr in local.wafv2-priority : alltrue([for x in pr : can(tonumber(x)) && try(tonumber(x) >= 0 && tonumber(x) == floor(tonumber(x)), false)])])
    priority-unique = alltrue([
      for stage, pr in local.wafv2-priority : length(pr) == length(distinct([for x in pr : try(tonumber(x), x)]))
    ])
    action-overrides = alltrue([
      for g in local.wafv2-groups : alltrue([for n, a in try(g.rule_action_overrides, {}) : anytrue([for k in local.action-keys : k == try(lower(a), null)])])
    ])

    shield-status = local.shield == null || try(local.shield.automatic_response_status, null) == null || anytrue([for s in ["ENABLED", "DISABLED", "IGNORED"] : s == local.shield.automatic_response_status])
    shield-action = local.shield == null || (
      try(local.shield.automatic_response_status, null) == "ENABLED"
      ? anytrue([for a in ["BLOCK", "COUNT"] : a == try(local.shield.automatic_response_action, null)])
      : try(local.shield.automatic_response_action, null) == null
    )
    shield-types = local.shield == null || try(local.shield.automatic_response_status, null) == null || (length(local.effective-types) > 0 && alltrue([for t in local.effective-types : contains(local.shield-layers, t)]))

    set-types = alltrue([for k, s in local.resource-sets : length(try(tolist(s.resource_type_list), [])) > 0])
    set-names = alltrue([for k, n in local.resource-set-names : n != "" && length(n) <= local.fms-name-max])
    set-keys  = alltrue([for k in try(tolist(local.p.resource_set_keys), []) : contains(keys(local.resource-sets), k)])
  }
}
