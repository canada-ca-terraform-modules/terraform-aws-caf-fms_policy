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

run "resource_type_not_matching_structured_resource_rejected" {
  command = plan

  variables {
    fms_policy = {
      kind          = "default"
      resource      = "alb"
      region        = "ca-central-1"
      profile       = "p3"
      environment   = "prod"
      ou_ids        = ["ou-ab12-abcd1234"]
      resource_type = "AWS::CloudFront::Distribution"
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  expect_failures = [aws_fms_policy.this]
}

run "tags_deletion_and_description_arguments" {
  command = plan

  variables {
    fms_policy = {
      kind                               = "default"
      name                               = "example-policy"
      description                        = "Example policy"
      ou_ids                             = ["ou-ab12-abcd1234"]
      resource_type                      = "AWS::CloudFront::Distribution"
      delete_all_policy_resources        = false
      delete_unused_fm_managed_resources = true
      tags                               = { owner = "team-x" }
      security_service = {
        type  = "WAFV2"
        wafv2 = { default_action = "ALLOW" }
      }
    }
  }

  assert {
    condition     = aws_fms_policy.this.delete_all_policy_resources == false && aws_fms_policy.this.delete_unused_fm_managed_resources == true && aws_fms_policy.this.description == "Example policy"
    error_message = "description and the two delete flags must be passed through"
  }
  assert {
    condition     = aws_fms_policy.this.tags["environment"] == "test" && aws_fms_policy.this.tags["owner"] == "team-x" && aws_fms_policy.this.tags["Name"] == "example-policy" && contains(keys(aws_fms_policy.this.tags), "module")
    error_message = "tags must merge caller tags, policy tags, the module tag and the Name tag"
  }
}
