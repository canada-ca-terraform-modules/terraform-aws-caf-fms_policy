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

run "unknown_kind_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind        = "global"
      resource    = "alb"
      region      = "ca-central-1"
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

run "exclusion_form_and_resource_type_list" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      region             = "ca-central-1"
      name               = "example-policy"
      exclude_ou_ids     = ["ou-ab12-efgh5678"]
      resource_type_list = ["AWS::CloudFront::Distribution", "AWS::ApiGateway::Stage"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = length(aws_fms_policy.this.exclude_map) == 1 && contains(aws_fms_policy.this.exclude_map[0].orgunit, "ou-ab12-efgh5678") && length(aws_fms_policy.this.include_map) == 0
    error_message = "exclude_ou_ids must be passed through exclude_map.orgunit, with no include_map"
  }
  assert {
    condition     = length(aws_fms_policy.this.resource_type_list) == 2 && aws_fms_policy.this.region == "ca-central-1"
    error_message = "resource_type_list and region must be passed through"
  }
}

run "no_exclude_map_by_default" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = length(aws_fms_policy.this.exclude_map) == 0
    error_message = "exclude_map must be absent unless exclude_ou_ids or exclude_account_ids is set"
  }
}

run "resource_type_and_list_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type      = "AWS::CloudFront::Distribution"
      resource_type_list = ["AWS::ApiGateway::Stage"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "resource_type_missing_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind   = "default"
      name   = "example-policy"
      ou_ids = ["ou-ab12-abcd1234"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

