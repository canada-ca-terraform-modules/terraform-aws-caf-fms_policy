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

run "custom_policy_without_tags_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind        = "custom"
      resource    = "cloudfront"
      region      = "us-east-1"
      profile     = "p6"
      environment = "nonprod"
      account     = "111111111111"
      app         = "App-1"
      account_ids = ["111111111111"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "BLOCK" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "custom_policy_excluding_by_tag_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind                  = "custom"
      resource              = "cloudfront"
      region                = "us-east-1"
      profile               = "p6"
      environment           = "nonprod"
      account               = "111111111111"
      app                   = "App-1"
      account_ids           = ["111111111111"]
      resource_tags         = { "example:include" = "app-1" }
      exclude_resource_tags = true
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "BLOCK" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "scope_ids_malformed_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind        = "custom"
      resource    = "cloudfront"
      region      = "us-east-1"
      profile     = "p6"
      environment = "nonprod"
      account     = "111111111111"
      app         = "App-1"
      account_ids = ["not-an-account"]
      resource_tags = {
        "example:include" = "app-1"
      }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "BLOCK" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

