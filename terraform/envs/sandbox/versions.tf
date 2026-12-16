terraform {
  required_version = ">= 1.10" # 1.10+ supports S3 state locking without DynamoDB

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
  }

  # Settings come from backend.hcl (gitignored) via `make init`,
  # so the bucket name and account ID stay out of the public repo.
  backend "s3" {}
}
