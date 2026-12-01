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

resource "aws_efs_file_system" "shared" {
  creation_token = "shared-c09"
  encrypted      = false
}
