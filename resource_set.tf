## Resource sets: sets of resources a policy can scope to (resource_type_list of e.g. AWS::EC2::VPC), keyed by name. The policy
## attaches the ones named in fms_policy.resource_set_keys, plus any literal fms_policy.resource_set_ids.
locals {
  resource-set-ids = toset(concat(
    try(tolist(local.p.resource_set_ids), []),
    [for k in try(tolist(local.p.resource_set_keys), []) : aws_fms_resource_set.this[k].id if contains(keys(local.resource-sets), k)],
  ))
}

resource "aws_fms_resource_set" "this" {
  for_each = local.resource-sets

  region = try(each.value.region, try(local.p.region, null))

  resource_set {
    name                = local.resource-set-names[each.key]
    description         = try(each.value.description, null)
    resource_type_list  = try(tolist(each.value.resource_type_list), null)
    resource_set_status = try(each.value.resource_set_status, null)
    update_token        = try(each.value.update_token, null)
  }

  # Tags - Merging tags provided by ESLZ with tags provided by the user. Name is last so the naming standard wins.
  tags = merge(var.tags, try(local.p.tags, {}), try(each.value.tags, {}), local.module_tag, { Name = local.resource-set-names[each.key] })

  dynamic "timeouts" {
    for_each = try(each.value.timeouts, null) != null ? [each.value.timeouts] : []
    content {
      create = try(timeouts.value.create, null)
      update = try(timeouts.value.update, null)
      delete = try(timeouts.value.delete, null)
    }
  }
}
