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

run "naming_prefix_invalid_rejected" {
  command = plan

  variables {
    name_prefix = "Bad Prefix"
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

  expect_failures = [var.name_prefix]
}

run "naming_custom_name_override" {
  command = plan

  variables {
    fms_policy = {
      kind        = "default"
      resource    = "alb"
      region      = "ca-central-1"
      profile     = "p3"
      environment = "prod"
      name        = " My Policy!_v1.0:a/b=c+d@e- "
      ou_ids      = ["ou-ab12-abcd1234"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = aws_fms_policy.this.name == "My Policy_v1.0:a/b=c+d@e"
    error_message = "name must win over the structured pattern, keep its case, keep the spaces Firewall Manager allows, lose characters it rejects (!) and be trimmed of hyphens and spaces at the ends"
  }
  assert {
    condition     = aws_fms_policy.this.tags["Name"] == "My Policy_v1.0:a/b=c+d@e"
    error_message = "The Name tag must follow the name"
  }
}

run "naming_custom_name_override_truncated" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = length(aws_fms_policy.this.name) == 128
    error_message = "A custom name must be cut to 128 characters"
  }
}

run "naming_custom_name_override_without_structured_keys" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      resource           = "alb"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::ElasticLoadBalancingV2::LoadBalancer"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = aws_fms_policy.this.name == "example-policy"
    error_message = "With a name, the region, profile and environment keys are not needed"
  }
}

run "naming_fallback_env_and_user_defined_string" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = aws_fms_policy.this.name == "G3Pg-app-1"
    error_message = "Without name or resource the policy is named <env>-<userDefinedString>, case kept"
  }
}

run "naming_fallback_without_env_rejected" {
  command = plan

  variables {
    env = null
    fms_policy = {
      kind               = "default"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "naming_fallback_truncated" {
  command = plan

  variables {
    userDefinedString = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    fms_policy = {
      kind               = "default"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = length(aws_fms_policy.this.name) == 128
    error_message = "A fallback name must be cut to 128 characters"
  }
}

run "resource_sets_absent_by_default" {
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
    condition     = length(aws_fms_resource_set.this) == 0
    error_message = "No resource set must exist unless fms_policy.resource_sets has an entry"
  }
}

run "resource_sets_present" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      resource_set_keys  = ["inspection-vpcs"]
      resource_sets = {
        inspection-vpcs = {
          description        = "Inspection VPCs"
          resource_type_list = ["AWS::EC2::VPC"]
          tags               = { owner = "team-x" }
        }
        "Named Set" = {
          name                = "Custom Set"
          resource_type_list  = ["AWS::EC2::VPC", "AWS::EC2::Subnet"]
          resource_set_status = "ACTIVE"
          timeouts            = { create = "10m" }
        }
      }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = length(aws_fms_resource_set.this) == 2
    error_message = "One resource set per resource_sets key"
  }
  assert {
    condition     = aws_fms_resource_set.this["inspection-vpcs"].resource_set[0].name == "example-policy-inspection-vpcs" && aws_fms_resource_set.this["inspection-vpcs"].resource_set[0].description == "Inspection VPCs"
    error_message = "A resource set is named <policy name>-<key> and keeps its description"
  }
  assert {
    condition     = aws_fms_resource_set.this["Named Set"].resource_set[0].name == "Custom Set" && aws_fms_resource_set.this["Named Set"].resource_set[0].resource_set_status == "ACTIVE" && length(aws_fms_resource_set.this["Named Set"].resource_set[0].resource_type_list) == 2
    error_message = "A resource set name overrides the derived one; its status and types are passed through"
  }
  assert {
    condition     = aws_fms_resource_set.this["inspection-vpcs"].tags["owner"] == "team-x" && aws_fms_resource_set.this["inspection-vpcs"].tags["Name"] == "example-policy-inspection-vpcs" && aws_fms_resource_set.this["inspection-vpcs"].tags["environment"] == "test"
    error_message = "A resource set carries the caller tags, its own tags and a Name tag"
  }
}

run "resource_set_default_name_is_cut_to_fit" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      resource_sets = {
        inspection-vpcs = { resource_type_list = ["AWS::EC2::VPC"] }
      }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = length(aws_fms_resource_set.this["inspection-vpcs"].resource_set[0].name) == 128 && endswith(aws_fms_resource_set.this["inspection-vpcs"].resource_set[0].name, "-inspection-vpcs")
    error_message = "A derived resource set name is at most 128 characters and keeps its key whole"
  }
}

run "resource_set_without_types_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind               = "default"
      name               = "example-policy"
      ou_ids             = ["ou-ab12-abcd1234"]
      resource_type_list = ["AWS::CloudFront::Distribution"]
      resource_sets = {
        inspection-vpcs = { description = "No types" }
      }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

