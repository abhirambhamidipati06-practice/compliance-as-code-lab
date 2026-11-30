terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "eu-west-1"
}

resource "aws_kms_key" "t_lab_kms_key" {
  description = "KMS key for T-Lab S3 bucket encryption"
}

resource "aws_s3_bucket" "t_lab_bucket" {
  bucket = "demo-bucket-abhir-1234"
}
