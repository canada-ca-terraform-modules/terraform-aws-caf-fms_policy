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

run "naming_account_number_malformed_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind          = "custom"
      resource      = "alb"
      region        = "ca-central-1"
      profile       = "p3"
      environment   = "prod"
      account       = "1111"
      app           = "a"
      account_ids   = ["111111111111"]
      resource_tags = { "example:include" = "a" }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "BLOCK" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "naming_invalid_resource_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      resource           = "nlb"
      region             = "ca-central-1"
      profile            = "p3"
      environment        = "prod"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::ElasticLoadBalancingV2::LoadBalancer"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "naming_invalid_region_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind        = "default"
      resource    = "alb"
      region      = "eu-west-1"
      profile     = "p3"
      environment = "prod"
      ou_ids      = ["ou-ab12-abcd1234"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

