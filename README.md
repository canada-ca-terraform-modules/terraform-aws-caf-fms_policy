# terraform-aws-caf-fms_policy

CAF-compliant Terraform module for creating one AWS Firewall Manager policy per module instance, with its resource sets. Supports the `aws_fms_policy` and `aws_fms_resource_set` resources of aws provider `~> 6.68` (tested against `6.71.0`). A WAFV2 or Shield Advanced policy is built from typed keys; the other policy types take their `managed_service_data` as given.

See [Scope](#scope) below for the `aws_fms_*` resource that is deliberately **not** part of this module.

## Usage

### ESLZ module block (`ESLZ/fms_policy.tf`)

```hcl
module "fms_policy" {
  source   = "github.com/canada-ca-terraform-modules/terraform-aws-caf-fms_policy.git?ref=v1.0.0"
  for_each = var.fms_policies

  userDefinedString = each.key
  env               = var.env
  fms_policy        = each.value
  tags              = var.tags
}
```

Config is always a map keyed by name, so a stack can carry any number of policies. See [`ESLZ/fms_policy.tfvars`](ESLZ/fms_policy.tfvars) for the full set of `fms_policy` object parameters.

### A default policy and a custom policy

A **default** policy covers organizational units and leaves out the resources that carry an exclusion tag; a **custom** policy covers accounts and evaluates the resources that carry a selection tag. The module names no tag: the keys and the values are the caller's.

```hcl
module "default_policy" {
  source = "../terraform-aws-caf-fms_policy"

  fms_policy = {
    kind                  = "default"
    resource              = "alb"
    region                = "ca-central-1"
    profile               = "p3"
    environment           = "prod"
    ou_ids                = ["ou-ab12-abcd1234"]
    remediation_enabled   = true
    resource_tags         = { "example:exclude" = "true" }
    exclude_resource_tags = true
    security_service = {
      type = "WAFV2"
      wafv2 = {
        default_action = "ALLOW"
        pre_process_rule_groups = [
          { vendor = "AWS", name = "AWSManagedRulesCommonRuleSet", override_action = "COUNT" },
        ]
      }
    }
  }
}

module "custom_policy" {
  source = "../terraform-aws-caf-fms_policy"

  fms_policy = {
    kind          = "custom"
    resource      = "alb"
    region        = "ca-central-1"
    profile       = "p3"
    environment   = "prod"
    account       = "111111111111"
    app           = "app-1"
    account_ids   = ["111111111111"]
    resource_tags = { "example:app" = "app-1" }
    security_service = {
      type  = "WAFV2"
      wafv2 = { default_action = "BLOCK" }
    }
  }
}
```

`module.default_policy.name` is `secops-alb-cacentral1-p3-prod-default` and `module.custom_policy.name` is `secops-alb-cacentral1-p3-prod-111111111111-app-1`.

## Rules the module enforces

Each rule is a `precondition` of the policy, so a plan fails with a message that names the key.

- **Scope.** A default policy is scoped in exactly one of two ways: by the organizational units it covers (`ou_ids`: `ou-xxxx-xxxxxxxx` or a root `r-xxxx`, passed to `include_map`), or by what it leaves out (`exclude_ou_ids` and `exclude_account_ids`, passed to `exclude_map`; it then applies to every account of the organization except those, so it needs at least one). Firewall Manager ignores `exclude_map` when there is an `include_map`, so the two cannot be combined: that exclusion would look effective and do nothing. A default policy takes no `account_ids`. A custom policy needs at least one account (`account_ids`, 12 digits, passed to `include_map`) and takes no organizational unit and no exclusion.
- **Tags.** A custom policy needs at least one entry in `resource_tags` and `exclude_resource_tags = false`: the tagged resources are the ones it evaluates. A default policy takes `resource_tags` only with `exclude_resource_tags = true`, and with two or more tags it needs `resource_tag_logical_operator = "OR"` (with `AND` a resource would have to carry every tag to be left out).
- **Resource type.** One of `resource_type`, `resource_type_list` (not both), or a structured `resource` (`cloudfront` is `AWS::CloudFront::Distribution`, `api` is `AWS::ApiGateway::Stage`, `alb` is `AWS::ElasticLoadBalancingV2::LoadBalancer`) that gives the type when neither is set.
- **WAFV2 data.** `default_action` is `ALLOW` or `BLOCK` and has no default. Every rule group takes exactly one identifier (a managed rule group by `vendor` and `name`, optionally a `version`, or a `rule_group_arn`) and an `override_action` of `COUNT` or `NONE` (never `ALLOW` or `BLOCK`). `priority`, when used, is set on every rule group of a list (`pre_process_rule_groups` or `post_process_rule_groups`) or on none, is a whole number of 0 or more and is unique within that list; the two lists have their own numbering.
- **Logging.** The WAFV2 data never carries a `loggingConfiguration`: the logging of the web ACLs that Firewall Manager creates is not configured through the policy. The typed builder never writes one, and a raw `managed_service_data` of a WAFV2 policy that contains one is rejected.
- **Shield Advanced.** `automatic_response_status` is `ENABLED`, `DISABLED` or `IGNORED`; `automatic_response_action` (`BLOCK` or `COUNT`) is required with `ENABLED` and not allowed otherwise; the automatic response applies to `AWS::CloudFront::Distribution` and `AWS::ElasticLoadBalancingV2::LoadBalancer` only.
- **Builders.** `security_service.wafv2`, `security_service.shield_advanced` and `security_service.managed_service_data` are exclusive, and a builder needs its policy type (`WAFV2`, `SHIELD_ADVANCED`).

### Tag values

The module sets no tag key and no tag value: `resource_tags` is passed as given, so the value of an exclusion tag (`true` or any other string) is the caller's choice.

## Naming

Names follow `Documentation/Standards/AWS-Naming-and-Tagging-Suffixes.md`, which lists no suffix for a Firewall Manager policy, so none is added. A policy name is 1 to 128 characters from `[\p{L}\p{Z}\p{N}_.:/=+\-@]` (the `PolicyName` of the Firewall Manager API); a resource set name has the same limits.

| Case | Name |
| ---- | ---- |
| `name` is set | `name`, with the case kept, characters outside `[0-9A-Za-z _.:/=+@-]` removed, cut at 128 characters, then trimmed of hyphens and spaces at both ends; it wins over everything below |
| `resource` is set, default policy | `<name_prefix>-<resource>-<region>-<profile>-<environment>-default` |
| `resource` is set, custom policy | `<name_prefix>-<resource>-<region>-<profile>-<environment>-<account>-<app>` |
| Neither | `<env>-<userDefinedString>`, sanitized like `name` |

A structured name is lowercase. `name_prefix` (variable, default `secops`) is 1 to 32 lowercase letters, digits and hyphens. `resource` is `cloudfront`, `api` or `alb`; `region` is `ca-central-1` (`cacentral1`), `ca-west-1` (`cawest1`) or `us-east-1` (`global`); `profile` is `p3` or `p6`; `environment` is `prod` or `nonprod`; a custom policy needs `account` (12 digits) and `app` (lowercased, characters outside letters, digits and hyphens removed, hyphens trimmed). A name outside these values fails a precondition.

Everything before `<app>` has a fixed length of at most 79 characters, so only `<app>` can be cut by the 128-character limit; a cut that lands on a hyphen is trimmed, so a name never ends with one. A resource set is named `<policy name>-<key>` (the key is kept whole, at most 64 characters; the policy name is cut to fit) unless its entry sets `name`. The `Name` tag always follows the name.

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
| ---- | ------- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.9 |
| <a name="requirement_aws"></a> [aws](#requirement\_aws) | ~> 6.68 |

## Providers

| Name | Version |
| ---- | ------- |
| <a name="provider_aws"></a> [aws](#provider\_aws) | 6.75.0 |

## Modules

No modules.

## Resources

| Name | Type |
| ---- | ---- |
| [aws_fms_policy.this](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/fms_policy) | resource |
| [aws_fms_resource_set.this](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/fms_resource_set) | resource |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_env"></a> [env](#input\_env) | (Optional) env value used in name generation of a policy that sets neither `name` nor `resource` (see the README, Naming) | `string` | `null` | no |
| <a name="input_fms_policy"></a> [fms\_policy](#input\_fms\_policy) | (Required) Object describing the Firewall Manager policy and its resource sets (see TFVars Parameters in the README). Optional `name` key overrides the derived policy name. | `any` | n/a | yes |
| <a name="input_name_prefix"></a> [name\_prefix](#input\_name\_prefix) | Prefix of a structured policy name (`<name_prefix>-<resource>-<region>-<profile>-<environment>-...`): lowercase letters, digits and hyphens, at most 32 characters. | `string` | `"secops"` | no |
| <a name="input_tags"></a> [tags](#input\_tags) | Tags applied to all resources (merged with fms\_policy.tags) | `map(string)` | `{}` | no |
| <a name="input_userDefinedString"></a> [userDefinedString](#input\_userDefinedString) | (Optional) UserDefinedString part of the name of a policy that sets neither `name` nor `resource` (see the README, Naming) | `string` | `null` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_arn"></a> [arn](#output\_arn) | Returns the ARN of the Firewall Manager policy |
| <a name="output_id"></a> [id](#output\_id) | Returns the ID of the Firewall Manager policy |
| <a name="output_managed_service_data"></a> [managed\_service\_data](#output\_managed\_service\_data) | Returns the managed\_service\_data JSON of the policy (the rendered document of a typed builder, or the raw value) |
| <a name="output_name"></a> [name](#output\_name) | Returns the name of the Firewall Manager policy |
| <a name="output_object"></a> [object](#output\_object) | Returns the attributes of the aws\_fms\_policy resource that callers use |
| <a name="output_policy_update_token"></a> [policy\_update\_token](#output\_policy\_update\_token) | Returns the update token of the policy, for optimistic locking |
| <a name="output_resource_set_arns"></a> [resource\_set\_arns](#output\_resource\_set\_arns) | Returns a map of resource set key to the ARN of the resource set |
| <a name="output_resource_set_ids"></a> [resource\_set\_ids](#output\_resource\_set\_ids) | Returns a map of resource set key to the ID of the resource set |
| <a name="output_resource_set_names"></a> [resource\_set\_names](#output\_resource\_set\_names) | Returns a map of resource set key to the name of the resource set |
<!-- END_TF_DOCS -->

## TFVars Parameters

Every key of the `fms_policy` object. A key that is not listed here is ignored.

### Policy (`module.tf`)

| Parameter | Type | Default | Description |
| --------- | ---- | ------- | ----------- |
| `kind` | string | none (required) | `default` (scoped by `ou_ids`, or by `exclude_ou_ids` and `exclude_account_ids`) or `custom` (scoped by `account_ids`). |
| `name` | string | `null` | Custom policy name; see Naming. |
| `description` | string | `null` | Description of the policy. |
| `region` | string | the provider's | Region of the policy (a CloudFront policy lives in `us-east-1`); also the region code of a structured name. |
| `resource` | string | `null` | Structured name and resource type: `cloudfront`, `api` or `alb`. |
| `profile`, `environment`, `account`, `app` | string | `null` | The other parts of a structured name; see Naming. |
| `ou_ids` | list(string) | `[]` | Organizational unit or root IDs a default policy covers (`include_map.orgunit`). A default policy needs these or the exclusions below, never both. |
| `account_ids` | list(string) | `[]` | Account IDs a custom policy covers (`include_map.account`). At least one for `custom`. |
| `exclude_ou_ids`, `exclude_account_ids` | list(string) | `[]` | Organizational units and accounts a default policy leaves out (`exclude_map.orgunit` and `exclude_map.account`); with them the default policy has no `ou_ids`. Not allowed with `ou_ids` or on a custom policy. |
| `resource_type` | string | from `resource` | One resource type, for example `AWS::CloudFront::Distribution`. |
| `resource_type_list` | set(string) | `null` | Several resource types; not together with `resource_type`. |
| `resource_tags` | map(string) | `{}` | Tags that choose the resources of the policy; the keys and values are the caller's. |
| `exclude_resource_tags` | bool | `false` | `true`: the tagged resources are left out (default policy); `false`: only the tagged resources are evaluated (custom policy). |
| `resource_tag_logical_operator` | string | `null` | `AND` or `OR` between several tags. |
| `remediation_enabled` | bool | `false` | Apply the policy automatically to new and existing resources. |
| `delete_all_policy_resources` | bool | provider default | On destroy, also remove the resources Firewall Manager created for the policy. |
| `delete_unused_fm_managed_resources` | bool | provider default | Remove protections from resources that leave the scope. |
| `resource_set_ids` | list(string) | `[]` | IDs of resource sets that exist outside this module. |
| `resource_set_keys` | list(string) | `[]` | Keys of `resource_sets` attached to the policy. |
| `resource_sets` | map(object) | `{}` | See Resource sets. |
| `tags` | map(string) | `{}` | Merged over the ESLZ-level tags; the module tag and the `Name` tag always follow. |
| `security_service` | object | none (required) | See Security service. |

### Security service (`policy_data.tf`)

| Parameter | Type | Default | Description |
| --------- | ---- | ------- | ----------- |
| `security_service.type` | string | none (required) | `WAF`, `WAFV2`, `SHIELD_ADVANCED`, `SECURITY_GROUPS_COMMON`, `SECURITY_GROUPS_CONTENT_AUDIT`, `SECURITY_GROUPS_USAGE_AUDIT`, `NETWORK_FIREWALL`, `DNS_FIREWALL`, `THIRD_PARTY_FIREWALL`, `IMPORT_NETWORK_FIREWALL` or `NETWORK_ACL_COMMON`. |
| `security_service.managed_service_data` | string or object | `null` | The data as given (an object is encoded as JSON): for a policy type without a builder, or an option a builder does not carry. Not together with a builder. |
| `security_service.wafv2` | object | `null` | WAFV2 builder, below. |
| `security_service.shield_advanced` | object | `null` | Shield Advanced builder, below. |
| `security_service.policy_option` | object | `null` | `network_firewall_policy` and `third_party_firewall_policy` (`firewall_deployment_model`), `network_acl_common_policy` (`network_acl_entry_set`: `force_remediate_for_first_entries`, `force_remediate_for_last_entries`, `first_entry` and `last_entry` lists of `egress`, `protocol`, `rule_action`, `cidr_block`, `ipv6_cidr_block`, `port_range { from, to }`, `icmp_type_code { code, type }`). |

WAFV2 builder, `security_service.wafv2`:

| Parameter | Type | Default | Description |
| --------- | ---- | ------- | ----------- |
| `default_action` | string | none (required) | `ALLOW` or `BLOCK`: what happens to a request no rule matches. |
| `override_customer_web_acl_association` | bool | `false` | Replace the web ACL a resource is already associated with. |
| `sampled_requests_enabled_for_default_actions` | bool | not sent | Sample the requests the default action handles. |
| `optimize_unassociated_web_acl` | bool | not sent | Create the web ACL only when a resource needs it. |
| `pre_process_rule_groups`, `post_process_rule_groups` | list(object) | `[]` | Rule groups evaluated before and after the rules of the account's own web ACL; see below. |

A rule group of `pre_process_rule_groups` or `post_process_rule_groups`:

| Parameter | Type | Default | Description |
| --------- | ---- | ------- | ----------- |
| `vendor`, `name` | string | none | A managed rule group (both). |
| `version` | string | the group's default | Version of the managed rule group. |
| `configs` | list(object) | not sent | `managedRuleGroupConfigs`, as given. |
| `rule_group_arn` | string | none | A custom rule group, instead of `vendor` and `name`. |
| `override_action` | string | none (required) | `COUNT` (record) or `NONE` (enforce the rule actions). |
| `excluded_rules` | list(string) | `[]` | Rules of the group switched off. |
| `rule_action_overrides` | map(string) | `{}` | Rule name to `allow`, `block`, `count`, `captcha` or `challenge`. |
| `sampled_requests_enabled` | bool | `true` | Sample the requests the group matches. |
| `priority` | number | list order | Whole number of 0 or more, unique within its list; on every entry or on none. |

Shield Advanced builder, `security_service.shield_advanced` (sends nothing when empty):

| Parameter | Type | Default | Description |
| --------- | ---- | ------- | ----------- |
| `automatic_response_status` | string | not sent | `ENABLED`, `DISABLED` or `IGNORED`; for `AWS::CloudFront::Distribution` and `AWS::ElasticLoadBalancingV2::LoadBalancer`. |
| `automatic_response_action` | string | not sent | `BLOCK` or `COUNT`; required with `ENABLED`, not allowed otherwise. |
| `override_customer_web_acl_classic` | bool | not sent | Replace a classic web ACL. |
| `optimize_unassociated_web_acl` | bool | not sent | Create the web ACL only when a resource needs it. |

### Resource sets (`resource_set.tf`)

`resource_sets` is a map keyed by name; `aws_fms_resource_set` per entry.

| Parameter | Type | Default | Description |
| --------- | ---- | ------- | ----------- |
| `resource_type_list` | list(string) | none (required) | Resource types the set can hold, for example `AWS::EC2::VPC`. |
| `name` | string | `<policy name>-<key>` | Custom name, sanitized like the policy name. |
| `description`, `resource_set_status`, `update_token` | string | `null` | `resource_set_status` is `ACTIVE` or `OUT_OF_ADMIN_SCOPE`. |
| `region` | string | the policy's | Region of the set. |
| `tags` | map(string) | `{}` | Merged over the policy's tags. |
| `timeouts` | object | `null` | `create`, `update`, `delete`. |

## Outputs beyond the policy

`managed_service_data` is the JSON sent to Firewall Manager; `resource_set_ids`, `resource_set_arns` and `resource_set_names` map each `resource_sets` key to the ID, the ARN and the name; `policy_update_token` is the token of the policy.

## Scope

`scripts/coverage_check.sh hashicorp/aws 6.71.0 aws_fms_ .` reports exactly one resource as missing: `aws_fms_admin_account`. It is **excluded on purpose**. It delegates the Firewall Manager administrator role of an organization from its management account; that delegation is not this module's job, which expects it to exist, so the resource is not part of the module. `aws_fms_policy` and `aws_fms_resource_set` are covered.

| File | Resources |
| ---- | --------- |
| `module.tf` | `aws_fms_policy` |
| `resource_set.tf` | `aws_fms_resource_set` |
