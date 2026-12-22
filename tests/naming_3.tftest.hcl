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

run "naming_missing_region_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind        = "default"
      resource    = "alb"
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

run "naming_invalid_profile_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind        = "default"
      resource    = "alb"
      region      = "ca-central-1"
      profile     = "p4"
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

run "naming_invalid_environment_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind        = "default"
      resource    = "alb"
      region      = "ca-central-1"
      profile     = "p3"
      environment = "dev"
      ou_ids      = ["ou-ab12-abcd1234"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "naming_prefix_input" {
  command = plan

  variables {
    name_prefix = "example"
    fms_policy = {
      kind        = "default"
      resource    = "alb"
      region      = "us-east-1"
      profile     = "p3"
      environment = "prod"
      ou_ids      = ["ou-ab12-abcd1234"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = aws_fms_policy.this.name == "example-alb-global-p3-prod-default"
    error_message = "name_prefix must replace the secops default"
  }
}

