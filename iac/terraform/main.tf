# INTENTIONALLY MISCONFIGURED. Scan-only for cloud security / IaC demos.
# DO NOT `terraform apply` this. Every resource tagged [VULN-Cxx].

provider "aws" {
  region     = "us-east-1"
  # [VULN-C08] Hardcoded provider credentials (fake)
  access_key = "AKIA4LUMENDEMO7Q2XWZ"
  secret_key = "q8Vb3LkP0zR7tYw2NcXe5HjM9sDf1GaU6iOp4KlZ"
}

# [VULN-C01] Public S3 bucket holding customer exports, no encryption, no versioning
resource "aws_s3_bucket" "customer_exports" {
  bucket = "lumen-customer-exports-demo"
}

resource "aws_s3_bucket_public_access_block" "customer_exports" {
  bucket                  = aws_s3_bucket.customer_exports.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "customer_exports" {
  bucket = aws_s3_bucket.customer_exports.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = ["s3:GetObject", "s3:ListBucket"]
      Resource  = ["${aws_s3_bucket.customer_exports.arn}", "${aws_s3_bucket.customer_exports.arn}/*"]
    }]
  })
}

# [VULN-C02] Security group open to the world on SSH, RDP and Postgres
resource "aws_security_group" "app" {
  name        = "lumen-app"
  description = "app servers"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# [VULN-C03] Wildcard IAM policy attached to the app role
resource "aws_iam_role" "app" {
  name = "lumen-app-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "app_admin" {
  name = "lumen-app-everything"
  role = aws_iam_role.app.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_instance_profile" "app" {
  name = "lumen-app"
  role = aws_iam_role.app.name
}

# [VULN-C04] EC2 with IMDSv1 allowed (SSRF -> credential theft), public IP, unencrypted disk
resource "aws_instance" "web" {
  ami                         = "ami-0c55b159cbfafe1f0"
  instance_type               = "t3.micro"
  associate_public_ip_address = true
  iam_instance_profile        = aws_iam_instance_profile.app.name
  vpc_security_group_ids      = [aws_security_group.app.id]

  metadata_options {
    http_tokens   = "optional"
    http_endpoint = "enabled"
  }

  root_block_device {
    encrypted = false
  }

  user_data = <<-EOT
    #!/bin/bash
    export DB_PASSWORD='Sup3rS3cretDBPass!'
  EOT
}

# [VULN-C05] Publicly accessible, unencrypted RDS with no backups and a hardcoded password
resource "aws_db_instance" "shop" {
  identifier              = "lumen-shop"
  engine                  = "postgres"
  instance_class          = "db.t3.micro"
  allocated_storage       = 20
  username                = "lumen_admin"
  password                = "Sup3rS3cretDBPass!"
  publicly_accessible     = true
  storage_encrypted       = false
  backup_retention_period = 0
  skip_final_snapshot     = true
  vpc_security_group_ids  = [aws_security_group.app.id]
}

# [VULN-C06] CloudTrail disabled for the account (logging off)
resource "aws_cloudtrail" "audit" {
  name                          = "lumen-audit"
  s3_bucket_name                = aws_s3_bucket.customer_exports.id
  enable_logging                = false
  is_multi_region_trail         = false
  enable_log_file_validation    = false
}
