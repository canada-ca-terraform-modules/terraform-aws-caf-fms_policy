# The SHIELD_ADVANCED builder of security_service_policy_data.managed_service_data. Each rejection run keeps every other rule
# satisfied and sits beside an accepting run of the same fixture.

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

run "shield_response_on_unsupported_resource_type_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind          = "default"
      name          = "example-policy"
      ou_ids        = ["ou-ab12-abcd1234"]
      resource_type = "AWS::EC2::EIP"
      security_service = {
        type = "SHIELD_ADVANCED"
        shield_advanced = {
          automatic_response_status = "ENABLED"
          automatic_response_action = "COUNT"
        }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "shield_and_wafv2_builders_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type            = "WAFV2"
        shield_advanced = { automatic_response_status = "DISABLED" }
        wafv2           = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}
