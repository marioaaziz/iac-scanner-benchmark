"""Builds the labeled test set: one secure "clean twin" and one "seeded mutant" per case.

Each mutant is made from its clean twin by exactly one text substitution, and the script
refuses to write a case unless that substitution matches exactly once. Run from the
project root:  python3 scripts/build_corpus.py
"""
import csv
import difflib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "corpus"

HEADER = """terraform {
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

"""

RDS = """resource "aws_db_instance" "app" {
  identifier                  = "app-db-%s"
  engine                      = "postgres"
  engine_version              = "16.3"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "appadmin"
  manage_master_user_password = true
  storage_encrypted           = true
  publicly_accessible         = false
  backup_retention_period     = 7
  deletion_protection         = true
  skip_final_snapshot         = false
}
"""

LB_LISTENER = """resource "aws_lb" "app" {
  name                       = "app-lb-%s"
  internal                   = true
  load_balancer_type         = "application"
  subnets                    = ["subnet-0123456789abcdef0", "subnet-0fedcba9876543210"]
  drop_invalid_header_fields = true
  enable_deletion_protection = true

  access_logs {
    bucket  = "example-lb-logs"
    enabled = true
  }
}

resource "aws_lb_target_group" "app" {
  name     = "app-tg-%s"
  port     = 443
  protocol = "HTTPS"
  vpc_id   = "vpc-0123456789abcdef0"
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.app.arn
  port              = 443
  protocol = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = "arn:aws:acm:us-west-2:123456789012:certificate/00000000-0000-0000-0000-000000000000"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
"""

TRAIL = """resource "aws_cloudtrail" "main" {
  name                          = "main-trail-%s"
  s3_bucket_name                = "example-trail-logs"
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  kms_key_id                    = "arn:aws:kms:us-west-2:123456789012:key/00000000-0000-0000-0000-000000000000"
  cloud_watch_logs_group_arn    = "arn:aws:logs:us-west-2:123456789012:log-group:trail:*"
  cloud_watch_logs_role_arn     = "arn:aws:iam::123456789012:role/trail-to-cw"
}
"""

# case_id, category, resource address, what changed, clean text, (old, new), why it is unsafe
CASES = [
    ("C01", "iam_access", "aws_iam_policy.app", "policy statement widened to Action * on Resource *",
     """resource "aws_iam_policy" "app" {
  name = "app-read-policy"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = ["arn:aws:s3:::example-app-bucket/*"] }]
  })
}
""",
     ('Action = ["s3:GetObject"], Resource = ["arn:aws:s3:::example-app-bucket/*"]', 'Action = ["*"], Resource = ["*"]'),
     "Grants full administrative access instead of least privilege"),
    ("C02", "iam_access", "aws_iam_role.app", "trust policy principal changed to *",
     """resource "aws_iam_role" "app" {
  name = "app-role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = "arn:aws:iam::123456789012:root" } }]
  })
}
""",
     ('Principal = { AWS = "arn:aws:iam::123456789012:root" }', 'Principal = { AWS = "*" }'),
     "Any AWS account can assume the role"),
    ("C03", "iam_access", "aws_iam_account_password_policy.strict", "minimum password length 14 -> 6",
     """resource "aws_iam_account_password_policy" "strict" {
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_numbers                = true
  require_uppercase_characters   = true
  require_symbols                = true
  allow_users_to_change_password = true
  max_password_age               = 90
  password_reuse_prevention      = 24
}
""",
     ("minimum_password_length        = 14", "minimum_password_length        = 6"),
     "Short passwords are easier to guess"),
    ("C04", "network_exposure", "aws_security_group.admin", "SSH ingress 10.0.0.0/16 -> 0.0.0.0/0",
     """resource "aws_security_group" "admin" {
  name        = "admin-ssh"
  description = "Admin SSH access"
  vpc_id      = "vpc-0123456789abcdef0"

  ingress {
    description = "SSH from internal network"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }

  egress {
    description = "HTTPS to internal services"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.1.0.0/16"]
  }
}
""",
     ('cidr_blocks = ["10.0.0.0/16"]', 'cidr_blocks = ["0.0.0.0/0"]'),
     "SSH open to the whole internet"),
    ("C05", "network_exposure", "aws_s3_bucket_public_access_block.data", "block_public_acls true -> false",
     """resource "aws_s3_bucket" "data" {
  bucket = "example-data-bucket-c05"
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
""",
     ("block_public_acls       = true", "block_public_acls       = false"),
     "Public ACLs can expose bucket contents"),
    ("C06", "network_exposure", "aws_db_instance.app", "publicly_accessible false -> true",
     RDS % "c06",
     ("publicly_accessible         = false", "publicly_accessible         = true"),
     "Database reachable from the internet"),
    ("C07", "encryption_at_rest", "aws_db_instance.app", "storage_encrypted true -> false",
     RDS % "c07",
     ("storage_encrypted           = true", "storage_encrypted           = false"),
     "Database storage not encrypted"),
    ("C08", "encryption_at_rest", "aws_ebs_volume.data", "encrypted true -> false",
     """resource "aws_ebs_volume" "data" {
  availability_zone = "us-west-2a"
  size              = 20
  encrypted         = true
}
""",
     ("encrypted         = true", "encrypted         = false"),
     "Disk volume not encrypted"),
    ("C09", "encryption_at_rest", "aws_efs_file_system.shared", "encrypted true -> false",
     """resource "aws_efs_file_system" "shared" {
  creation_token = "shared-c09"
  encrypted      = true
}
""",
     ("encrypted      = true", "encrypted      = false"),
     "Shared file system not encrypted"),
    ("C10", "encryption_in_transit", "aws_lb_listener.https", "listener protocol HTTPS -> HTTP",
     LB_LISTENER % ("c10", "c10"),
     ('protocol = "HTTPS"\n  ssl_policy', 'protocol = "HTTP"\n  ssl_policy'),
     "Traffic to the load balancer is unencrypted"),
    ("C11", "encryption_in_transit", "aws_lb_listener.https", "TLS policy TLS13-1-2-2021-06 -> 2016-08 (allows TLS 1.0)",
     LB_LISTENER % ("c11", "c11"),
     ('ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"', 'ssl_policy        = "ELBSecurityPolicy-2016-08"'),
     "Old TLS versions allowed"),
    ("C12", "encryption_in_transit", "aws_cloudfront_distribution.site", "viewer_protocol_policy redirect-to-https -> allow-all",
     """resource "aws_cloudfront_distribution" "site" {
  enabled             = true
  default_root_object = "index.html"

  origin {
    domain_name = "example-site-bucket.s3.us-west-2.amazonaws.com"
    origin_id   = "s3-site"
  }

  default_cache_behavior {
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
    target_origin_id       = "s3-site"
    viewer_protocol_policy = "redirect-to-https"
    cache_policy_id        = "658327ea-f89d-4fab-a63d-7e88639e58f6"
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    acm_certificate_arn      = "arn:aws:acm:us-east-1:123456789012:certificate/00000000-0000-0000-0000-000000000000"
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}
""",
     ('viewer_protocol_policy = "redirect-to-https"', 'viewer_protocol_policy = "allow-all"'),
     "Viewers can connect over plain HTTP"),
    ("C13", "logging_monitoring", "aws_cloudtrail.main", "enable_log_file_validation true -> false",
     TRAIL % "c13",
     ("enable_log_file_validation    = true", "enable_log_file_validation    = false"),
     "Log tampering cannot be detected"),
    ("C14", "logging_monitoring", "aws_cloudtrail.main", "is_multi_region_trail true -> false",
     TRAIL % "c14",
     ("is_multi_region_trail         = true", "is_multi_region_trail         = false"),
     "Activity in other regions is not logged"),
    ("C15", "logging_monitoring", "aws_lb.app", "access_logs enabled true -> false",
     """resource "aws_lb" "app" {
  name                       = "app-lb-c15"
  internal                   = true
  load_balancer_type         = "application"
  subnets                    = ["subnet-0123456789abcdef0", "subnet-0fedcba9876543210"]
  drop_invalid_header_fields = true
  enable_deletion_protection = true

  access_logs {
    bucket  = "example-lb-logs"
    enabled = true
  }
}
""",
     ("    enabled = true", "    enabled = false"),
     "Load balancer requests are not logged"),
]


def main():
    rows = []
    for case_id, category, address, change, body, (old, new), why in CASES:
        clean = HEADER + body
        if clean.count(old) != 1:
            raise SystemExit(f"{case_id}: substitution text found {clean.count(old)} times, expected exactly 1")
        mutant = clean.replace(old, new)
        changed = [l for l in difflib.unified_diff(clean.splitlines(), mutant.splitlines(), lineterm="", n=0)
                   if l[:1] in "+-" and not l.startswith(("+++", "---"))]
        if len(changed) != 2:
            raise SystemExit(f"{case_id}: expected one changed line, diff shows {changed}")
        for kind, text in (("clean", clean), ("mutants", mutant)):
            d = CORPUS / kind / case_id
            d.mkdir(parents=True, exist_ok=True)
            (d / "main.tf").write_text(text)
        rows.append({
            "case_id": case_id, "category": category, "resource_address": address,
            "clean_file": f"corpus/clean/{case_id}/main.tf", "mutant_file": f"corpus/mutants/{case_id}/main.tf",
            "change": change, "why_unsafe": why,
        })
    with open(ROOT / "labels.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"Wrote {len(rows)} cases ({len(rows) * 2} files) and labels.csv")


if __name__ == "__main__":
    main()
