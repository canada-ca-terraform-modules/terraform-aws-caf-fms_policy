## Names of the policy and of its resource sets.
## A Firewall Manager PolicyName and ResourceSet Name are 1 to 128 characters from [\p{L}\p{Z}\p{N}_.:/=+\-@]. A derived or
## overridden name keeps the ASCII part of that charset, [0-9A-Za-z _.:/=+@-]. Nothing requires a begin or end character, but a
## cut or an empty part can leave a hyphen at either end, so the name is truncated, then trimmed of hyphens and spaces.
##
## A policy name comes from, in this order:
##   1. fms_policy.name (sanitized, case kept);
##   2. the structured keys when fms_policy.resource is set, always lowercase:
##        default: <name_prefix>-<resource>-<region code>-<profile>-<environment>-default
##        custom:  <name_prefix>-<resource>-<region code>-<profile>-<environment>-<account>-<app>
##      The prefix is at most 32 characters and everything before <app> has a fixed length, so only <app> can be cut;
##   3. <env>-<userDefinedString> (sanitized, case kept) for a policy that follows no structured pattern.
locals {
  fms-name-regex = "/[^0-9A-Za-z _.:\\/=+@-]/"
  fms-name-trim  = "- "
  fms-name-max   = 128

  resource-codes = { cloudfront = "cloudfront", api = "api", alb = "alb" }
  region-codes   = { "ca-central-1" = "cacentral1", "ca-west-1" = "cawest1", "us-east-1" = "global" }
  profiles       = ["p3", "p6"]
  environments   = ["prod", "nonprod"]
  # The resource type a structured `resource` stands for, used when no resource_type or resource_type_list is given.
  resource-types = {
    cloudfront = "AWS::CloudFront::Distribution"
    api        = "AWS::ApiGateway::Stage"
    alb        = "AWS::ElasticLoadBalancingV2::LoadBalancer"
  }

  fms-policy-name-custom = trim(substr(replace(try(tostring(local.p.name), ""), local.fms-name-regex, ""), 0, local.fms-name-max), local.fms-name-trim)

  structured = try(local.p.resource, null) != null && local.fms-policy-name-custom == ""
  account    = try(tostring(local.p.account), null)
  app        = trim(replace(lower(try(tostring(local.p.app), "")), "/[^0-9a-z-]/", ""), "-")

  structured-parts = [
    var.name_prefix,
    try(local.resource-codes[local.p.resource], null),
    try(local.region-codes[local.p.region], null),
    try(tostring(local.p.profile), null),
    try(tostring(local.p.environment), null),
    local.kind == "default" ? "default" : local.account,
    local.kind == "custom" ? local.app : null,
  ]
  fms-policy-name-structured = trim(substr(lower(join("-", [for x in local.structured-parts : x if x != null && x != ""])), 0, local.fms-name-max), local.fms-name-trim)

  fallback-name = trim(substr("${replace(var.env != null ? var.env : "", local.fms-name-regex, "")}-${replace(var.userDefinedString != null ? var.userDefinedString : "", local.fms-name-regex, "")}", 0, local.fms-name-max), local.fms-name-trim)

  fms-policy-name = local.fms-policy-name-custom != "" ? local.fms-policy-name-custom : (local.structured ? local.fms-policy-name-structured : local.fallback-name)

  # A resource set is named <policy name>-<key>: the key is kept whole (at most 64 characters) and the policy name is cut to fit.
  resource-set-key-names = {
    for k, s in local.resource-sets : k => substr(replace(k, local.fms-name-regex, ""), 0, 64)
  }
  resource-set-names-custom = {
    for k, s in local.resource-sets : k => trim(substr(replace(try(tostring(s.name), ""), local.fms-name-regex, ""), 0, local.fms-name-max), local.fms-name-trim)
  }
  resource-set-names = {
    for k, s in local.resource-sets : k => (
      local.resource-set-names-custom[k] != ""
      ? local.resource-set-names-custom[k]
      : trim("${substr(local.fms-policy-name, 0, local.fms-name-max - 1 - length(local.resource-set-key-names[k]))}-${local.resource-set-key-names[k]}", local.fms-name-trim)
    )
  }
}
