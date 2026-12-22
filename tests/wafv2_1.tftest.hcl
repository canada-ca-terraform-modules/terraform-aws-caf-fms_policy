# The WAFV2 builder of security_service_policy_data.managed_service_data. Each rejection run keeps every other rule satisfied and
# sits beside an accepting run of the same fixture.

mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

variables {
  env               = "G3Pg"
  userDefinedString = "app-1"
  tags              = { environment = "test" }
}

run "wafv2_rule_groups_accepted" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      region             = "ca-central-1"
      resource_type_list = ["AWS::ElasticLoadBalancingV2::LoadBalancer"]
      security_service = {
        type = "WAFV2"
        wafv2 = {
          default_action                               = "BLOCK"
          override_customer_web_acl_association        = true
          sampled_requests_enabled_for_default_actions = true
          optimize_unassociated_web_acl                = true
          pre_process_rule_groups = [
            {
              vendor                   = "AWS"
              name                     = "AWSManagedRulesCommonRuleSet"
              version                  = "Version_1.0"
              override_action          = "NONE"
              excluded_rules           = ["SizeRestrictions_BODY"]
              sampled_requests_enabled = false
              priority                 = 10
              rule_action_overrides    = { NoUserAgent_HEADER = "COUNT" }
            },
            {
              rule_group_arn  = "arn:aws:wafv2:ca-central-1:111111111111:regional/rulegroup/app-1/11111111-2222-3333-4444-555555555555"
              override_action = "COUNT"
              priority        = 5
            },
          ]
          post_process_rule_groups = [
            {
              vendor          = "AWS"
              name            = "AWSManagedRulesAmazonIpReputationList"
              override_action = "COUNT"
              priority        = 5
            },
          ]
        }
      }
    }
  }

  assert {
    condition     = jsondecode(output.managed_service_data).type == "WAFV2" && jsondecode(output.managed_service_data).defaultAction.type == "BLOCK" && jsondecode(output.managed_service_data).overrideCustomerWebACLAssociation == true
    error_message = "The data must carry the type, the explicit default action and the web ACL association flag"
  }
  assert {
    condition     = jsondecode(output.managed_service_data).preProcessRuleGroups[0].ruleGroupType == "RuleGroup" && jsondecode(output.managed_service_data).preProcessRuleGroups[0].ruleGroupArn == "arn:aws:wafv2:ca-central-1:111111111111:regional/rulegroup/app-1/11111111-2222-3333-4444-555555555555" && jsondecode(output.managed_service_data).preProcessRuleGroups[0].overrideAction.type == "COUNT"
    error_message = "Pre process rule groups are ordered by priority, so the custom rule group (5) comes before the managed one (10)"
  }
  assert {
    condition     = jsondecode(output.managed_service_data).preProcessRuleGroups[1].ruleGroupType == "ManagedRuleGroup" && jsondecode(output.managed_service_data).preProcessRuleGroups[1].managedRuleGroupIdentifier.vendorName == "AWS" && jsondecode(output.managed_service_data).preProcessRuleGroups[1].managedRuleGroupIdentifier.managedRuleGroupName == "AWSManagedRulesCommonRuleSet" && jsondecode(output.managed_service_data).preProcessRuleGroups[1].managedRuleGroupIdentifier.version == "Version_1.0" && jsondecode(output.managed_service_data).preProcessRuleGroups[1].managedRuleGroupIdentifier.versionEnabled == true
    error_message = "A managed rule group is identified by vendor, name and version"
  }
  assert {
    condition     = jsondecode(output.managed_service_data).preProcessRuleGroups[1].excludeRules[0].name == "SizeRestrictions_BODY" && jsondecode(output.managed_service_data).preProcessRuleGroups[1].sampledRequestsEnabled == false && jsondecode(output.managed_service_data).preProcessRuleGroups[1].overrideAction.type == "NONE"
    error_message = "Excluded rules, sampled requests and the override action must be passed through"
  }
  assert {
    condition     = jsondecode(output.managed_service_data).preProcessRuleGroups[1].ruleActionOverrides[0].name == "NoUserAgent_HEADER" && contains(keys(jsondecode(output.managed_service_data).preProcessRuleGroups[1].ruleActionOverrides[0].actionToUse), "count")
    error_message = "A rule action override must name the rule and the action to use"
  }
  assert {
    condition     = length(jsondecode(output.managed_service_data).postProcessRuleGroups) == 1 && jsondecode(output.managed_service_data).postProcessRuleGroups[0].sampledRequestsEnabled == true
    error_message = "The post process list is separate and a rule group samples requests by default; the priority 5 of the post list does not clash with the pre list"
  }
  assert {
    condition     = jsondecode(output.managed_service_data).sampledRequestsEnabledForDefaultActions == true && jsondecode(output.managed_service_data).optimizeUnassociatedWebACL == true
    error_message = "The default action sampling and the unassociated web ACL optimization must be JSON booleans"
  }
  assert {
    condition     = !contains(keys(jsondecode(output.managed_service_data)), "loggingConfiguration")
    error_message = "The builder never emits loggingConfiguration"
  }
}

run "wafv2_list_order_without_priority" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type = "WAFV2"
        wafv2 = {
          default_action = "ALLOW"
          pre_process_rule_groups = [
            { vendor = "AWS", name = "AWSManagedRulesKnownBadInputsRuleSet", override_action = "COUNT" },
            { vendor = "AWS", name = "AWSManagedRulesCommonRuleSet", override_action = "NONE" },
          ]
        }
      }
    }
  }

  assert {
    condition     = jsondecode(output.managed_service_data).preProcessRuleGroups[0].managedRuleGroupIdentifier.managedRuleGroupName == "AWSManagedRulesKnownBadInputsRuleSet" && jsondecode(output.managed_service_data).preProcessRuleGroups[1].managedRuleGroupIdentifier.managedRuleGroupName == "AWSManagedRulesCommonRuleSet"
    error_message = "Without priority the rule groups keep the order of the list"
  }
  assert {
    condition     = jsondecode(output.managed_service_data).defaultAction.type == "ALLOW" && jsondecode(output.managed_service_data).overrideCustomerWebACLAssociation == false && length(jsondecode(output.managed_service_data).postProcessRuleGroups) == 0
    error_message = "The web ACL association is not overridden and the post process list is empty unless set"
  }
  assert {
    condition     = !contains(keys(jsondecode(output.managed_service_data).preProcessRuleGroups[0].managedRuleGroupIdentifier), "version") && jsondecode(output.managed_service_data).preProcessRuleGroups[0].managedRuleGroupIdentifier.vendorName == "AWS"
    error_message = "A managed rule group without a version takes the default version"
  }
}

run "wafv2_default_action_missing_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { pre_process_rule_groups = [{ vendor = "AWS", name = "AWSManagedRulesCommonRuleSet", override_action = "NONE" }] }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "wafv2_default_action_unknown_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "COUNT" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "wafv2_override_action_allow_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type = "WAFV2"
        wafv2 = {
          default_action          = "ALLOW"
          pre_process_rule_groups = [{ vendor = "AWS", name = "AWSManagedRulesCommonRuleSet", override_action = "ALLOW" }]
        }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

