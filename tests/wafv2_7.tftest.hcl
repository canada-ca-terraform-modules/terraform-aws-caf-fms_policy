# The WAFV2 policy data never carries a loggingConfiguration, whatever form the data is given in. The rejection sits beside an accepting
# run of the same raw data without it.

mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

variables {
  env               = "G3Pg"
  userDefinedString = "app-1"
}

run "raw_wafv2_data_without_logging_is_accepted" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type                 = "WAFV2"
        managed_service_data = { type = "WAFV2", defaultAction = { type = "ALLOW" }, preProcessRuleGroups = [], postProcessRuleGroups = [] }
      }
    }
  }

  assert {
    condition     = !strcontains(output.managed_service_data, "loggingConfiguration")
    error_message = "The accepted raw data carries no loggingConfiguration"
  }
}

run "raw_wafv2_data_with_logging_is_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type                 = "WAFV2"
        managed_service_data = { type = "WAFV2", defaultAction = { type = "ALLOW" }, preProcessRuleGroups = [], postProcessRuleGroups = [], loggingConfiguration = { logDestinationConfigs = ["arn:aws:logs:ca-central-1:111111111111:log-group:aws-waf-logs-example"] } }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}
