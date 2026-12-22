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

run "default_policy_accepted" {
  command = plan

  variables {
    fms_policy = {
      kind                  = "default"
      resource              = "alb"
      region                = "ca-central-1"
      profile               = "p3"
      environment           = "prod"
      ou_ids                = ["ou-ab12-abcd1234", "ou-ab12-efgh5678"]
      remediation_enabled   = true
      resource_tags         = { "example:include" = "app-1", "example:exclude" = "true" }
      exclude_resource_tags = true

      resource_tag_logical_operator = "OR"
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = aws_fms_policy.this.name == "secops-alb-cacentral1-p3-prod-default"
    error_message = "A default policy is named <prefix>-<resource>-<region>-<profile>-<environment>-default"
  }
  assert {
    condition     = length(aws_fms_policy.this.include_map) == 1 && length(aws_fms_policy.this.include_map[0].orgunit) == 2 && aws_fms_policy.this.include_map[0].account == null
    error_message = "A default policy is scoped to its organizational units through include_map.orgunit"
  }
  assert {
    condition     = aws_fms_policy.this.remediation_enabled == true && aws_fms_policy.this.exclude_resource_tags == true && aws_fms_policy.this.resource_tag_logical_operator == "OR"
    error_message = "remediation_enabled, exclude_resource_tags and the logical operator must be passed through"
  }
  assert {
    condition     = aws_fms_policy.this.resource_tags["example:exclude"] == "true" && aws_fms_policy.this.resource_tags["example:include"] == "app-1"
    error_message = "resource_tags must be passed as given: the module names no tag key"
  }
  assert {
    condition     = aws_fms_policy.this.resource_type == "AWS::ElasticLoadBalancingV2::LoadBalancer"
    error_message = "A structured resource alb must give the load balancer resource type"
  }
}

run "default_policy_without_ou_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind                  = "default"
      resource              = "alb"
      region                = "ca-central-1"
      profile               = "p3"
      environment           = "prod"
      remediation_enabled   = true
      resource_tags         = { "example:include" = "app-1", "example:exclude" = "true" }
      exclude_resource_tags = true

      resource_tag_logical_operator = "OR"
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "default_policy_with_accounts_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind        = "default"
      resource    = "alb"
      region      = "ca-central-1"
      profile     = "p3"
      environment = "prod"
      ou_ids      = ["ou-ab12-abcd1234"]
      account_ids = ["111111111111"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "default_policy_without_tags_accepted" {
  command = plan

  variables {
    fms_policy = {
      kind        = "default"
      resource    = "alb"
      region      = "ca-central-1"
      profile     = "p3"
      environment = "prod"
      ou_ids      = ["r-ab12"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = aws_fms_policy.this.exclude_resource_tags == false && aws_fms_policy.this.resource_tags == null && aws_fms_policy.this.remediation_enabled == false
    error_message = "Without resource_tags the policy evaluates every resource, and remediation is off unless asked for"
  }
  assert {
    condition     = contains(aws_fms_policy.this.include_map[0].orgunit, "r-ab12")
    error_message = "An organizational unit root ID is a valid scope"
  }
}

run "default_policy_tags_without_exclude_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind                  = "default"
      resource              = "alb"
      region                = "ca-central-1"
      profile               = "p3"
      environment           = "prod"
      ou_ids                = ["ou-ab12-abcd1234"]
      resource_tags         = { "example:exclude" = "true" }
      exclude_resource_tags = false
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

