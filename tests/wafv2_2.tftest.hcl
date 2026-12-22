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

run "wafv2_override_action_missing_rejected" {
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
          default_action           = "ALLOW"
          post_process_rule_groups = [{ vendor = "AWS", name = "AWSManagedRulesCommonRuleSet" }]
        }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "wafv2_identifier_both_rejected" {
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
          pre_process_rule_groups = [{
            vendor          = "AWS"
            name            = "AWSManagedRulesCommonRuleSet"
            rule_group_arn  = "arn:aws:wafv2:ca-central-1:111111111111:regional/rulegroup/app-1/11111111-2222-3333-4444-555555555555"
            override_action = "NONE"
          }]
        }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "wafv2_identifier_none_rejected" {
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
          pre_process_rule_groups = [{ override_action = "NONE" }]
        }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

