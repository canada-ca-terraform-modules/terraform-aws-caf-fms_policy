# The two scopes of a default policy: the organizational units it covers, or the accounts and units it leaves out. Firewall Manager
# ignores an exclusion next to an inclusion, so the module rejects the combination. Each rejection run changes one thing from the
# accepting run before it.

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

run "default_policy_scoped_by_exclusions_is_accepted" {
  command = plan

  variables {
    fms_policy = {
      kind                = "default"
      resource            = "alb"
      region              = "ca-central-1"
      profile             = "p3"
      environment         = "prod"
      exclude_ou_ids      = ["ou-ab12-efgh5678"]
      exclude_account_ids = ["111111111111", "222222222222"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = length(aws_fms_policy.this.include_map) == 0 && length(aws_fms_policy.this.exclude_map) == 1 && length(aws_fms_policy.this.exclude_map[0].account) == 2
    error_message = "A default policy scoped by exclusions applies to every account except those: no include_map, and the accounts and units in exclude_map"
  }
}

run "default_policy_with_inclusions_and_exclusions_is_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind                = "default"
      resource            = "alb"
      region              = "ca-central-1"
      profile             = "p3"
      environment         = "prod"
      ou_ids              = ["ou-ab12-abcd1234"]
      exclude_account_ids = ["111111111111"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "custom_policy_with_exclusions_is_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind                  = "custom"
      resource              = "alb"
      region                = "ca-central-1"
      profile               = "p3"
      environment           = "prod"
      account               = "111111111111"
      app                   = "app-1"
      account_ids           = ["111111111111"]
      exclude_account_ids   = ["222222222222"]
      resource_tags         = { "example:include" = "app-1" }
      exclude_resource_tags = false
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "custom_policy_without_exclusions_is_accepted" {
  command = plan

  variables {
    fms_policy = {
      kind                  = "custom"
      resource              = "alb"
      region                = "ca-central-1"
      profile               = "p3"
      environment           = "prod"
      account               = "111111111111"
      app                   = "app-1"
      account_ids           = ["111111111111"]
      resource_tags         = { "example:include" = "app-1" }
      exclude_resource_tags = false
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = length(aws_fms_policy.this.exclude_map) == 0 && length(aws_fms_policy.this.include_map) == 1
    error_message = "A custom policy is scoped by include_map.account alone"
  }
}
