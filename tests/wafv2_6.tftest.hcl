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

run "service_type_unknown_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type                 = "WAF2"
        managed_service_data = "{}"
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}
