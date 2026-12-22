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

run "wafv2_without_data_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service   = { type = "WAFV2" }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "wafv2_builder_and_raw_data_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type                 = "WAFV2"
        wafv2                = { default_action = "ALLOW" }
        managed_service_data = "{\"type\":\"WAFV2\"}"
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "wafv2_raw_data_passthrough" {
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
    condition     = jsondecode(output.managed_service_data).defaultAction.type == "ALLOW" && length(jsondecode(output.managed_service_data).preProcessRuleGroups) == 0
    error_message = "A raw managed_service_data object is encoded as given"
  }
}

run "other_type_raw_string_passthrough" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::EC2::VPC"]
      security_service = {
        type                 = "DNS_FIREWALL"
        managed_service_data = "{\"type\":\"DNS_FIREWALL\",\"preProcessRuleGroups\":[],\"postProcessRuleGroups\":[]}"
      }
    }
  }

  assert {
    condition     = output.managed_service_data == "{\"type\":\"DNS_FIREWALL\",\"preProcessRuleGroups\":[],\"postProcessRuleGroups\":[]}" && aws_fms_policy.this.security_service_policy_data[0].type == "DNS_FIREWALL"
    error_message = "A raw JSON string is used as is, for a policy type without a builder"
  }
}

run "wafv2_builder_with_other_type_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::EC2::VPC"]
      security_service = {
        type  = "DNS_FIREWALL"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

