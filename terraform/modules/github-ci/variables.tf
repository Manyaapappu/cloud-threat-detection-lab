variable "name" {
  description = "Prefix for resource names"
  type        = string
}

variable "github_oidc_sub_prefix" {
  description = "Start of the OIDC sub claim for the repo: gh api repos/OWNER/REPO/actions/oidc/customization/sub (sub_claim_prefix)"
  type        = string
}

variable "wazuh_instance_id" {
  description = "Wazuh server: the only instance the workflow may send commands to"
  type        = string
}

variable "instance_ids" {
  description = "Instances the workflow may start and stop (Wazuh and the NAT)"
  type        = list(string)
}
