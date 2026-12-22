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

run "wafv2_vendor_without_name_rejected" {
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
          pre_process_rule_groups = [{ vendor = "AWS", override_action = "NONE" }]
        }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "wafv2_priority_duplicate_in_pre_rejected" {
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
            { vendor = "AWS", name = "AWSManagedRulesCommonRuleSet", override_action = "NONE", priority = 1 },
            { vendor = "AWS", name = "AWSManagedRulesKnownBadInputsRuleSet", override_action = "NONE", priority = 1 },
          ]
        }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "wafv2_priority_duplicate_in_post_rejected" {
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
          post_process_rule_groups = [
            { vendor = "AWS", name = "AWSManagedRulesCommonRuleSet", override_action = "NONE", priority = 2 },
            { vendor = "AWS", name = "AWSManagedRulesKnownBadInputsRuleSet", override_action = "NONE", priority = 2 },
          ]
        }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

