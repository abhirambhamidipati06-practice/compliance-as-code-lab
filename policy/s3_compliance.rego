package main

import rego.v1

# ---------- helpers ----------

bucket_ref(name) := sprintf("${aws_s3_bucket.%s.id}", [name])

required_tags := {"Name", "Environment"}

allowed_regions := {"us-east-1", "ap-south-1"}

# ---------- S3-001: public access must be fully blocked ----------

has_public_access_block(name) if {
	some _, pab in input.resource.aws_s3_bucket_public_access_block
	pab.bucket == bucket_ref(name)
	pab.block_public_acls == true
	pab.block_public_policy == true
	pab.ignore_public_acls == true
	pab.restrict_public_buckets == true
}

deny contains msg if {
	some name, _ in input.resource.aws_s3_bucket
	not has_public_access_block(name)
	msg := sprintf("[S3-001] Bucket '%s' must have a public access block with all four settings set to true", [name])
}

# ---------- S3-002: versioning must be enabled ----------

has_versioning(name) if {
	some _, v in input.resource.aws_s3_bucket_versioning
	v.bucket == bucket_ref(name)
	v.versioning_configuration.status == "Enabled"
}

deny contains msg if {
	some name, _ in input.resource.aws_s3_bucket
	not has_versioning(name)
	msg := sprintf("[S3-002] Bucket '%s' must have versioning enabled", [name])
}

# ---------- S3-003: encryption must use KMS ----------

has_kms_encryption(name) if {
	some _, e in input.resource.aws_s3_bucket_server_side_encryption_configuration
	e.bucket == bucket_ref(name)
	e.rule.apply_server_side_encryption_by_default.sse_algorithm == "aws:kms"
}

deny contains msg if {
	some name, _ in input.resource.aws_s3_bucket
	not has_kms_encryption(name)
	msg := sprintf("[S3-003] Bucket '%s' must be encrypted with KMS (sse_algorithm = aws:kms)", [name])
}

# ---------- S3-004: mandatory tags ----------

deny contains msg if {
	some name, bucket in input.resource.aws_s3_bucket
	present := {tag | some tag, _ in bucket.tags}
	missing := required_tags - present
	count(missing) > 0
	msg := sprintf("[S3-004] Bucket '%s' is missing required tags: %v", [name, sort(missing)])
}

deny contains msg if {
	some name, bucket in input.resource.aws_s3_bucket
	not bucket.tags
	msg := sprintf("[S3-004] Bucket '%s' is missing required tags: %v", [name, sort(required_tags)])
}

# ---------- S3-005: naming standard ----------

deny contains msg if {
	some name, bucket in input.resource.aws_s3_bucket
	not startswith(bucket.bucket, "t-lab-")
	msg := sprintf("[S3-005] Bucket '%s' has name '%s' which must start with the prefix 't-lab-'", [name, bucket.bucket])
}
