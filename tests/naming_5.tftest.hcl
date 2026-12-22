# Policy and resource set names: the structured pattern, its limits, the `name` override and the <env>-<userDefinedString>
# fallback. A Firewall Manager policy name is 1 to 128 characters from [\p{L}\p{Z}\p{N}_.:/=+\-@].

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

run "resource_set_key_unknown_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      resource_set_keys  = ["missing"]
      resource_sets = {
        inspection-vpcs = { resource_type_list = ["AWS::EC2::VPC"] }
      }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}
