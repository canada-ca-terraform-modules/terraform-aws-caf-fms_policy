variable "tags" {
  description = "Tags applied to all resources (merged with fms_policy.tags)"
  type        = map(string)
  default     = {}
}

variable "env" {
  description = "(Optional) env value used in name generation of a policy that sets neither `name` nor `resource` (see the README, Naming)"
  type        = string
  default     = null
}

variable "userDefinedString" {
  description = "(Optional) UserDefinedString part of the name of a policy that sets neither `name` nor `resource` (see the README, Naming)"
  type        = string
  default     = null
}

variable "name_prefix" {
  description = "Prefix of a structured policy name (`<name_prefix>-<resource>-<region>-<profile>-<environment>-...`): lowercase letters, digits and hyphens, at most 32 characters."
  type        = string
  default     = "secops"

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$", var.name_prefix))
    error_message = "name_prefix must be 1 to 32 lowercase letters, digits or hyphens, beginning and ending with a letter or digit."
  }
}

variable "fms_policy" {
  description = "(Required) Object describing the Firewall Manager policy and its resource sets (see TFVars Parameters in the README). Optional `name` key overrides the derived policy name."
  type        = any
}
