package main

import rego.v1

# ---------- KMS-001: key rotation must be enabled ----------

deny contains msg if {
	some name, key in input.resource.aws_kms_key
	not key.enable_key_rotation == true
	msg := sprintf("[KMS-001] KMS key '%s' must have enable_key_rotation = true", [name])
}

# ---------- REG-001: only approved regions ----------

deny contains msg if {
	region := input.provider.aws.region
	not region in {"us-east-1", "ap-south-1"}
	msg := sprintf("[REG-001] AWS region '%s' is not approved. Allowed: us-east-1, ap-south-1", [region])
}
