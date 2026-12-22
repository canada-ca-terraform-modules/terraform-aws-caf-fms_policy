fms_policies = {
  # A default policy: scoped to organizational units, it leaves out the resources that carry an exclusion tag.
  default-waf = {                      # Key defines the userDefinedString; used in the name only when neither `name` nor `resource` is set
    kind        = "default"            # Required: "default" (scoped by ou_ids, or by exclude_ou_ids and exclude_account_ids) or "custom" (scoped by account_ids)
    resource    = "alb"                # Structured name and resource type: cloudfront, api or alb (AWS::ElasticLoadBalancingV2::LoadBalancer)
    region      = "ca-central-1"       # Region of the policy and its name code (ca-central-1 is cacentral1, ca-west-1 is cawest1, us-east-1 is global; CloudFront policies live in us-east-1)
    profile     = "p3"                 # Structured name: p3 or p6
    environment = "prod"               # Structured name: prod or nonprod
    ou_ids      = ["ou-ab12-abcd1234"] # A default policy needs ou_ids (the units it covers) or the exclude_* lists below, never both: organizational unit IDs (or r-xxxx root IDs) in scope
    # The name is "secops-alb-cacentral1-p3-prod-default"

    remediation_enabled           = true                           # Optional: apply the policy to new and existing resources automatically (default false)
    exclude_resource_tags         = true                           # With resource_tags on a default policy: the tagged resources are left out
    resource_tag_logical_operator = "OR"                           # Required with several tags on a default policy: a resource with any one of them is left out
    resource_tags                 = { "example:exclude" = "true" } # Caller's choice of keys and values: resources carrying them are out of scope

    security_service = {
      type = "WAFV2" # Policy type: WAFV2, WAF, SHIELD_ADVANCED, SECURITY_GROUPS_*, NETWORK_FIREWALL, DNS_FIREWALL, THIRD_PARTY_FIREWALL, IMPORT_NETWORK_FIREWALL or NETWORK_ACL_COMMON
      wafv2 = {
        default_action                        = "ALLOW" # Required, no default: ALLOW or BLOCK for requests no rule matches
        override_customer_web_acl_association = false   # Optional: replace the web ACL a resource already has (default false)
        # sampled_requests_enabled_for_default_actions = true # Optional: sample the requests the default action handles
        # optimize_unassociated_web_acl                = true # Optional: let Firewall Manager create the web ACL only when a resource needs it

        pre_process_rule_groups = [ # Evaluated before the rules of the account's own web ACL; list order, or `priority` when every entry has one
          {
            vendor          = "AWS"                          # Managed rule group: vendor ...
            name            = "AWSManagedRulesCommonRuleSet" # ... and name (use rule_group_arn instead for a custom rule group, never both)
            override_action = "COUNT"                        # Required: COUNT (record only) or NONE (enforce the rule actions)
            # version                  = "Version_1.0"      # Optional: pin a version (default: the default version of the group)
            # excluded_rules           = ["SizeRestrictions_BODY"] # Optional: rules of the group switched off
            # rule_action_overrides    = { NoUserAgent_HEADER = "COUNT" } # Optional: rule name to allow, block, count, captcha or challenge
            # sampled_requests_enabled = true               # Optional: sample requests (default true)
            # priority                 = 10                 # Optional: whole number, unique within this list; set on every entry or on none
            # configs                  = [...]              # Optional: managedRuleGroupConfigs, as given
          },
        ]
        post_process_rule_groups = [ # Evaluated after the rules of the account's own web ACL
          {
            rule_group_arn  = "arn:aws:wafv2:ca-central-1:111111111111:regional/rulegroup/app-1/11111111-2222-3333-4444-555555555555" # Custom rule group in the policy's Region
            override_action = "NONE"                                                                                                  # COUNT or NONE
          },
        ]
      }
    }
  }

  # A custom policy: scoped to accounts, it evaluates the resources that carry the selection tag.
  app-1 = {
    kind        = "custom"         # Required: a custom policy is scoped by account_ids
    resource    = "cloudfront"     # AWS::CloudFront::Distribution
    region      = "us-east-1"      # Name code "global"
    profile     = "p3"             # Structured name: p3 or p6
    environment = "nonprod"        # Structured name: prod or nonprod
    account     = "111111111111"   # Custom name: the account number of the application
    app         = "app-1"          # Custom name: the application name (lowercase letters, digits and hyphens)
    account_ids = ["111111111111"] # Required for a custom policy: account IDs in scope
    # The name is "secops-cloudfront-global-p3-nonprod-111111111111-app-1"

    remediation_enabled   = true                        # Apply the policy to new and existing resources automatically
    resource_tags         = { "example:app" = "app-1" } # Required for a custom policy: only the resources carrying these tags are evaluated
    exclude_resource_tags = false                       # Must stay false for a custom policy

    security_service = {
      type = "WAFV2" # Policy type
      wafv2 = {
        default_action = "BLOCK" # Required, no default: requests no rule matches are blocked
        pre_process_rule_groups = [
          {
            vendor          = "AWS"                                  # Managed rule group vendor
            name            = "AWSManagedRulesKnownBadInputsRuleSet" # Managed rule group name
            override_action = "NONE"                                 # Enforce the actions of the group's rules (COUNT would only record the matches)
          },
        ]
      }
    }
  }

  # Shield Advanced with the automatic application-layer response.
  # shield = {
  #   kind               = "default"
  #   name               = "example-shield"                 # Free name (see `name` below), instead of the structured keys
  #   ou_ids             = ["ou-ab12-abcd1234"]
  #   region             = "us-east-1"
  #   resource_type_list = ["AWS::CloudFront::Distribution", "AWS::ElasticLoadBalancingV2::LoadBalancer"] # The automatic response applies to these two only
  #   security_service = {
  #     type = "SHIELD_ADVANCED"
  #     shield_advanced = {
  #       automatic_response_status         = "ENABLED" # ENABLED, DISABLED or IGNORED
  #       automatic_response_action         = "BLOCK"   # Required with ENABLED (BLOCK or COUNT), not allowed otherwise
  #       override_customer_web_acl_classic = false     # Optional: replace a classic web ACL
  #       optimize_unassociated_web_acl     = false     # Optional
  #     }
  #   }
  # }

  # --- Other keys of every policy (module.tf) ---
  # name                               = "My Policy"      # Optional: replaces the derived name; letters, digits and _.:/=+@- and spaces, at most 128, wins over the structured keys
  # description                        = "..."            # Optional
  # resource_type                      = "AWS::ApiGateway::Stage" # Optional: instead of `resource`; or resource_type_list = [...] (not both)
  # exclude_ou_ids                     = ["ou-ab12-efgh5678"]     # Instead of ou_ids, never with it: the default policy applies to every account except these organizational units and accounts
  # exclude_account_ids                = ["222222222222"]         # Instead of ou_ids, never with it: accounts left out (Firewall Manager ignores exclusions next to ou_ids)
  # delete_all_policy_resources        = false            # Optional: on destroy, remove the resources Firewall Manager created in the member accounts
  # delete_unused_fm_managed_resources = true             # Optional: remove protections from resources that leave the scope
  # tags                               = { owner = "team-x" } # Optional: merged with ESLZ-level tags

  # --- Policy types without a builder (module.tf) ---
  # security_service = {
  #   type                 = "DNS_FIREWALL"                 # Any other type takes managed_service_data as a JSON string or an object
  #   managed_service_data = "{\"type\":\"DNS_FIREWALL\",\"preProcessRuleGroups\":[],\"postProcessRuleGroups\":[]}"
  #   # policy_option = { network_firewall_policy = { firewall_deployment_model = "DISTRIBUTED" } } # Optional: also third_party_firewall_policy, network_acl_common_policy
  # }

  # --- Resource sets (resource_set.tf) ---
  # resource_sets = {                                      # Map keyed by name; named "<policy name>-<key>"
  #   inspection-vpcs = {
  #     resource_type_list = ["AWS::EC2::VPC"]             # Required
  #     # description = "..."; name = "..."; resource_set_status = "ACTIVE"; update_token = "..."; region = "..."; tags = {}; timeouts = { create = "10m" } # Optional
  #   }
  # }
  # resource_set_keys = ["inspection-vpcs"]                # Optional: resource_sets keys attached to the policy
  # resource_set_ids  = ["abcdefghij0123456789ab"]         # Optional: IDs of resource sets that exist outside this module
}
