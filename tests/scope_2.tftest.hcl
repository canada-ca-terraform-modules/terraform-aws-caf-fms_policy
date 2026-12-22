# Policy kinds, scope and the tags that choose a policy's resources. Each rejection run keeps every other rule satisfied and
# sits beside the accepting run of the same fixture.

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

run "default_policy_several_tags_with_and_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind                  = "default"
      resource              = "alb"
      region                = "ca-central-1"
      profile               = "p3"
      environment           = "prod"
      ou_ids                = ["ou-ab12-abcd1234"]
      resource_tags         = { "example:include" = "app-1", "example:exclude" = "true" }
      exclude_resource_tags = true
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "custom_policy_accepted" {
  command = plan

  variables {
    fms_policy = {
      kind          = "custom"
      resource      = "cloudfront"
      region        = "us-east-1"
      profile       = "p6"
      environment   = "nonprod"
      account       = "111111111111"
      app           = "App-1"
      account_ids   = ["111111111111", "222222222222"]
      resource_tags = { "example:include" = "app-1" }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "BLOCK" }
      }
    }
  }

  assert {
    condition     = aws_fms_policy.this.name == "secops-cloudfront-global-p6-nonprod-111111111111-app-1"
    error_message = "A custom policy is named <prefix>-<resource>-<region>-<profile>-<environment>-<account>-<app>, lowercase, us-east-1 being global"
  }
  assert {
    condition     = length(aws_fms_policy.this.include_map[0].account) == 2 && aws_fms_policy.this.include_map[0].orgunit == null
    error_message = "A custom policy is scoped to its accounts through include_map.account"
  }
  assert {
    condition     = aws_fms_policy.this.exclude_resource_tags == false && aws_fms_policy.this.resource_tags["example:include"] == "app-1"
    error_message = "A custom policy evaluates the resources that carry its tag"
  }
  assert {
    condition     = aws_fms_policy.this.resource_type == "AWS::CloudFront::Distribution"
    error_message = "A structured resource cloudfront must give the distribution resource type"
  }
}

run "custom_policy_without_account_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind          = "custom"
      resource      = "cloudfront"
      region        = "us-east-1"
      profile       = "p6"
      environment   = "nonprod"
      account       = "111111111111"
      app           = "App-1"
      resource_tags = { "example:include" = "app-1" }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "BLOCK" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "custom_policy_with_ous_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind          = "custom"
      resource      = "cloudfront"
      region        = "us-east-1"
      profile       = "p6"
      environment   = "nonprod"
      account       = "111111111111"
      app           = "App-1"
      account_ids   = ["111111111111"]
      ou_ids        = ["ou-ab12-abcd1234"]
      resource_tags = { "example:include" = "app-1" }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "BLOCK" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

