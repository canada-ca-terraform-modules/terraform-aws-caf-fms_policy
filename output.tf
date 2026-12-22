output "id" {
  description = "Returns the ID of the Firewall Manager policy"
  value       = aws_fms_policy.this.id
}

output "arn" {
  description = "Returns the ARN of the Firewall Manager policy"
  value       = aws_fms_policy.this.arn
}

output "name" {
  description = "Returns the name of the Firewall Manager policy"
  value       = aws_fms_policy.this.name
}

output "policy_update_token" {
  description = "Returns the update token of the policy, for optimistic locking"
  value       = aws_fms_policy.this.policy_update_token
}

output "managed_service_data" {
  description = "Returns the managed_service_data JSON of the policy (the rendered document of a typed builder, or the raw value)"
  value       = local.managed-service-data
}

output "resource_set_ids" {
  description = "Returns a map of resource set key to the ID of the resource set"
  value       = { for k, s in aws_fms_resource_set.this : k => s.id }
}

output "resource_set_arns" {
  description = "Returns a map of resource set key to the ARN of the resource set"
  value       = { for k, s in aws_fms_resource_set.this : k => s.arn }
}

output "resource_set_names" {
  description = "Returns a map of resource set key to the name of the resource set"
  value       = local.resource-set-names
}

output "object" {
  description = "Returns the attributes of the aws_fms_policy resource that callers use"
  value = {
    id                  = aws_fms_policy.this.id
    arn                 = aws_fms_policy.this.arn
    name                = aws_fms_policy.this.name
    resource_type       = aws_fms_policy.this.resource_type
    resource_type_list  = aws_fms_policy.this.resource_type_list
    remediation_enabled = aws_fms_policy.this.remediation_enabled
    policy_update_token = aws_fms_policy.this.policy_update_token
    tags_all            = aws_fms_policy.this.tags_all
  }
}
