terraform {
  required_version = ">= 1.9"
}

variable "fms_policies" {
  description = "Firewall Manager policies to deploy, keyed by name"
  type        = any
  default     = {}
}

module "fms_policy" {
  source   = "github.com/canada-ca-terraform-modules/terraform-aws-caf-fms_policy.git?ref=v1.0.0"
  for_each = var.fms_policies

  userDefinedString = each.key
  env               = var.env
  fms_policy        = each.value
  tags              = var.tags
}
