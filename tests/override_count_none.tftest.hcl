# COUNT records matches without blocking, and an explicit change of the same rule group to NONE enforces its rule actions: the same fixture,
# one value different, shows the move.

mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

variables {
  env               = "G3Pg"
  userDefinedString = "app-1"
}

run "rule_group_in_count_mode_only_records" {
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
            { vendor = "AWS", name = "AWSManagedRulesCommonRuleSet", override_action = "COUNT" },
          ]
        }
      }
    }
  }

  assert {
    condition     = jsondecode(output.managed_service_data).preProcessRuleGroups[0].overrideAction.type == "COUNT"
    error_message = "A COUNT override makes the group's rules record their matches without blocking"
  }
}

run "same_rule_group_changed_to_none_enforces" {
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
            { vendor = "AWS", name = "AWSManagedRulesCommonRuleSet", override_action = "NONE" },
          ]
        }
      }
    }
  }

  assert {
    condition     = jsondecode(output.managed_service_data).preProcessRuleGroups[0].overrideAction.type == "NONE"
    error_message = "A NONE override leaves the group's own rule actions in force, so the explicit change from COUNT enforces them"
  }
  assert {
    condition     = jsondecode(output.managed_service_data).preProcessRuleGroups[0].managedRuleGroupIdentifier.managedRuleGroupName == "AWSManagedRulesCommonRuleSet"
    error_message = "The group is the same one as in the COUNT run"
  }
}
