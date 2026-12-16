# TFLint settings for the whole repo.
config {
  # Also lint the modules that envs/sandbox calls.
  call_module_type = "local"
}

# Terraform language rules: naming, unused variables, pinned versions.
plugin "terraform" {
  enabled = true
  preset  = "recommended"
}

# AWS rules: invalid instance types, bad AMI IDs, and similar mistakes.
plugin "aws" {
  enabled = true
  version = "0.50.0"
  source  = "github.com/terraform-linters/tflint-ruleset-aws"
}
