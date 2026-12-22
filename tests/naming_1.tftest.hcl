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

# The fixture of every custom run below: only the key a run names changes.
run "naming_min_length" {
  command = plan

  variables {
    fms_policy = {
      kind          = "custom"
      resource      = "api"
      region        = "ca-west-1"
      profile       = "p3"
      environment   = "prod"
      account       = "111111111111"
      app           = "a"
      account_ids   = ["111111111111"]
      resource_tags = { "example:include" = "a" }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "BLOCK" }
      }
    }
  }

  assert {
    condition     = aws_fms_policy.this.name == "secops-api-cawest1-p3-prod-111111111111-a"
    error_message = "The shortest custom name keeps every part; ca-west-1 is cawest1"
  }
  assert {
    condition     = aws_fms_policy.this.resource_type == "AWS::ApiGateway::Stage"
    error_message = "A structured resource api must give the API Gateway stage resource type"
  }
}

run "naming_default_ca_central" {
  command = plan

  variables {
    fms_policy = {
      kind        = "default"
      resource    = "cloudfront"
      region      = "ca-central-1"
      profile     = "p6"
      environment = "nonprod"
      ou_ids      = ["ou-ab12-abcd1234"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = aws_fms_policy.this.name == "secops-cloudfront-cacentral1-p6-nonprod-default"
    error_message = "ca-central-1 is cacentral1 and a default name ends in -default"
  }
}

run "naming_max_length" {
  command = plan

  variables {
    fms_policy = {
      kind          = "custom"
      resource      = "alb"
      region        = "ca-central-1"
      profile       = "p3"
      environment   = "prod"
      account       = "111111111111"
      app           = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
      account_ids   = ["111111111111"]
      resource_tags = { "example:include" = "a" }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "BLOCK" }
      }
    }
  }

  assert {
    condition     = length(aws_fms_policy.this.name) == 128 && startswith(aws_fms_policy.this.name, "secops-alb-cacentral1-p3-prod-111111111111-x") && endswith(aws_fms_policy.this.name, "xxxxx")
    error_message = "An app that brings the name to exactly 128 characters must be kept whole"
  }
}

run "naming_over_max_length_is_cut" {
  command = plan

  variables {
    fms_policy = {
      kind          = "custom"
      resource      = "alb"
      region        = "ca-central-1"
      profile       = "p3"
      environment   = "prod"
      account       = "111111111111"
      app           = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
      account_ids   = ["111111111111"]
      resource_tags = { "example:include" = "a" }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "BLOCK" }
      }
    }
  }

  assert {
    condition     = length(aws_fms_policy.this.name) == 128 && startswith(aws_fms_policy.this.name, "secops-alb-cacentral1-p3-prod-111111111111-xxx")
    error_message = "A long app must be cut at 128 characters and nothing else"
  }
}

# The 128th character of the untrimmed name is the hyphen after 84 x: the cut must not leave it at the end.
run "naming_truncation_boundary_trims_hyphen" {
  command = plan

  variables {
    fms_policy = {
      kind          = "custom"
      resource      = "alb"
      region        = "ca-central-1"
      profile       = "p3"
      environment   = "prod"
      account       = "111111111111"
      app           = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx-yyyy"
      account_ids   = ["111111111111"]
      resource_tags = { "example:include" = "a" }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "BLOCK" }
      }
    }
  }

  assert {
    condition     = length(aws_fms_policy.this.name) == 127 && endswith(aws_fms_policy.this.name, "x")
    error_message = "A cut that lands on the hyphen must be trimmed"
  }
}

run "naming_app_is_sanitized" {
  command = plan

  variables {
    fms_policy = {
      kind          = "custom"
      resource      = "alb"
      region        = "ca-central-1"
      profile       = "p3"
      environment   = "prod"
      account       = "111111111111"
      app           = "-My_App 1-"
      account_ids   = ["111111111111"]
      resource_tags = { "example:include" = "a" }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "BLOCK" }
      }
    }
  }

  assert {
    condition     = aws_fms_policy.this.name == "secops-alb-cacentral1-p3-prod-111111111111-myapp1"
    error_message = "The app is lowercased, characters outside letters, digits and hyphens are removed and the ends are trimmed"
  }
}

run "naming_app_without_characters_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind          = "custom"
      resource      = "alb"
      region        = "ca-central-1"
      profile       = "p3"
      environment   = "prod"
      account       = "111111111111"
      app           = "_ _"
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

run "naming_custom_without_app_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind          = "custom"
      resource      = "alb"
      region        = "ca-central-1"
      profile       = "p3"
      environment   = "prod"
      account       = "111111111111"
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

run "naming_custom_without_account_number_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind          = "custom"
      resource      = "alb"
      region        = "ca-central-1"
      profile       = "p3"
      environment   = "prod"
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

