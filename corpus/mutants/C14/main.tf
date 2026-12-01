terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-west-2"
}

resource "aws_cloudtrail" "main" {
  name                          = "main-trail-c14"
  s3_bucket_name                = "example-trail-logs"
  is_multi_region_trail         = false
  include_global_service_events = true
  enable_log_file_validation    = true
  kms_key_id                    = "arn:aws:kms:us-west-2:123456789012:key/00000000-0000-0000-0000-000000000000"
  cloud_watch_logs_group_arn    = "arn:aws:logs:us-west-2:123456789012:log-group:trail:*"
  cloud_watch_logs_role_arn     = "arn:aws:iam::123456789012:role/trail-to-cw"
}
