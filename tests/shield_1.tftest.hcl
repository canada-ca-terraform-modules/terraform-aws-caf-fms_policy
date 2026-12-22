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

run "shield_automatic_response_accepted" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      region             = "us-east-1"
      resource_type_list = ["AWS::CloudFront::Distribution", "AWS::ElasticLoadBalancingV2::LoadBalancer"]
      security_service = {
        type = "SHIELD_ADVANCED"
        shield_advanced = {
          automatic_response_status         = "ENABLED"
          automatic_response_action         = "BLOCK"
          override_customer_web_acl_classic = true
          optimize_unassociated_web_acl     = true
        }
      }
    }
  }

  assert {
    condition     = jsondecode(output.managed_service_data).type == "SHIELD_ADVANCED" && jsondecode(output.managed_service_data).automaticResponseConfiguration.automaticResponseStatus == "ENABLED" && jsondecode(output.managed_service_data).automaticResponseConfiguration.automaticResponseAction == "BLOCK"
    error_message = "The application-layer automatic response must carry its status and action"
  }
  assert {
    condition     = jsondecode(output.managed_service_data).overrideCustomerWebaclClassic == true && jsondecode(output.managed_service_data).optimizeUnassociatedWebACL == true
    error_message = "The classic web ACL override and the unassociated web ACL optimization must be passed through"
  }
  assert {
    condition     = length(aws_fms_policy.this.resource_type_list) == 2 && aws_fms_policy.this.security_service_policy_data[0].type == "SHIELD_ADVANCED"
    error_message = "Shield Advanced takes its resource types from resource_type_list"
  }
}

run "shield_response_disabled_accepted" {
  command = plan

  variables {
    fms_policy = {
      kind          = "default"
      name          = "example-policy"
      ou_ids        = ["ou-ab12-abcd1234"]
      resource_type = "AWS::CloudFront::Distribution"
      security_service = {
        type            = "SHIELD_ADVANCED"
        shield_advanced = { automatic_response_status = "DISABLED" }
      }
    }
  }

  assert {
    condition     = jsondecode(output.managed_service_data).automaticResponseConfiguration.automaticResponseStatus == "DISABLED" && !contains(keys(jsondecode(output.managed_service_data).automaticResponseConfiguration), "automaticResponseAction")
    error_message = "A disabled automatic response has no action"
  }
}

run "shield_without_options_has_no_data" {
  command = plan

  variables {
    fms_policy = {
      kind          = "default"
      name          = "example-policy"
      ou_ids        = ["ou-ab12-abcd1234"]
      resource_type = "AWS::EC2::EIP"
      security_service = {
        type            = "SHIELD_ADVANCED"
        shield_advanced = {}
      }
    }
  }

  assert {
    condition     = output.managed_service_data == null
    error_message = "Shield Advanced without options sends no managed_service_data"
  }
}

run "shield_response_enabled_without_action_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type            = "SHIELD_ADVANCED"
        shield_advanced = { automatic_response_status = "ENABLED" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "shield_action_with_disabled_response_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type = "SHIELD_ADVANCED"
        shield_advanced = {
          automatic_response_status = "DISABLED"
          automatic_response_action = "COUNT"
        }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "shield_response_status_unknown_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type            = "SHIELD_ADVANCED"
        shield_advanced = { automatic_response_status = "ON" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

