terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

resource "aws_kms_key" "t_lab_kms_key" {
  description         = "KMS key for T-Lab S3 bucket encryption"
  enable_key_rotation = true
}

resource "aws_s3_bucket" "t_lab_bucket" {
  bucket = "t-lab-devsecops-bucket-abhir-1234"

  tags = {
    Name        = "T-Lab-Bucket"
    Environment = "Lab"
  }
}

resource "aws_s3_bucket_public_access_block" "t_lab_bucket_block" {
  bucket = aws_s3_bucket.t_lab_bucket.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "t_lab_bucket_versioning" {
  bucket = aws_s3_bucket.t_lab_bucket.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "t_lab_bucket_encryption" {
  bucket = aws_s3_bucket.t_lab_bucket.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.t_lab_kms_key.arn
    }
  }
}
