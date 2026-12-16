provider "aws" {
  region = var.region

  # Every resource gets these tags automatically. The nightly stop role
  # only works on Project = lab, so nothing can be missed by forgetting a tag.
  default_tags {
    tags = {
      Project     = "lab"
      Environment = "sandbox"
      ManagedBy   = "terraform"
      Repo        = "cloud-threat-detection-lab"
    }
  }
}
