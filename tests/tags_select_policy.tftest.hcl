# A resource carrying both tags leaves the default policy and is selected by the custom policy. Firewall Manager does the matching, so the
# test shows the two policies' tag settings against the policy names: each value is the name of the policy it steers, and the two
# policies use opposite exclusion settings, so a resource with both tags is outside the first and inside the second.

mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

variables {
  env               = "G3Pg"
  userDefinedString = "app-1"
}

run "default_policy_leaves_the_resources_that_carry_its_own_name" {
  command = plan

  variables {
    fms_policy = {
      kind                          = "default"
      resource                      = "alb"
      region                        = "ca-central-1"
      profile                       = "p3"
      environment                   = "prod"
      exclude_account_ids           = ["222222222222"]
      exclude_resource_tags         = true
      resource_tag_logical_operator = "OR"
      resource_tags                 = { "example:exclude" = "secops-alb-cacentral1-p3-prod-default" }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = aws_fms_policy.this.resource_tags["example:exclude"] == aws_fms_policy.this.name && aws_fms_policy.this.exclude_resource_tags == true
    error_message = "The default policy leaves out the resources whose exclusion tag holds its own name"
  }
}

run "custom_policy_selects_the_resources_that_carry_its_own_name" {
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
      exclude_resource_tags = false
      resource_tags         = { "example:include" = "secops-alb-cacentral1-p3-prod-111111111111-app-1" }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = aws_fms_policy.this.resource_tags["example:include"] == aws_fms_policy.this.name && aws_fms_policy.this.exclude_resource_tags == false
    error_message = "The custom policy evaluates only the resources whose selection tag holds its own name"
  }
}
