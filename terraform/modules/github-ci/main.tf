# Phase 4c: lets the GitHub Actions detection-test workflow sign in to AWS with
# OIDC (no stored keys). GitHub issues a short-lived token per run; AWS trusts it
# only for this repo's main branch, and the role can only do what the test needs.

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  account = data.aws_caller_identity.current.account_id
  region  = data.aws_region.current.region
  p       = data.aws_partition.current.partition
}

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    # Only workflows running on main of this one repo. Forks, pull requests and
    # other branches get a different "sub" and are refused. GitHub now puts the
    # owner and repo numeric IDs in "sub" (immutable subject), so a deleted and
    # re-created repo with the same name can't take over the role.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["${var.github_oidc_sub_prefix}:ref:refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "ci" {
  name                 = "${var.name}-github-detection-ci"
  description          = "GitHub Actions detection tests (OIDC). Runs 4 Stratus techniques and reads Wazuh alerts."
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 7200
}

data "aws_iam_policy_document" "ci" {
  #checkov:skip=CKV_AWS_356:ssm:GetCommandInvocation/ListCommandInvocations support no resource types, so they need "*"
  # Remaining "*" resources are List/Describe calls that AWS doesn't allow to be scoped.
  # Start/stop only the Wazuh server and the NAT, and send commands only to Wazuh.
  statement {
    sid       = "StartStopLab"
    actions   = ["ec2:StartInstances", "ec2:StopInstances"]
    resources = [for id in var.instance_ids : "arn:${local.p}:ec2:${local.region}:${local.account}:instance/${id}"]
  }
  statement {
    sid = "Describe"
    # DescribeAccountAttributes: Stratus's sign-in check.
    actions   = ["ec2:DescribeInstances", "ec2:DescribeInstanceStatus", "ec2:DescribeAccountAttributes", "ssm:DescribeInstanceInformation"]
    resources = ["*"]
  }
  statement {
    sid     = "QueryWazuh"
    actions = ["ssm:SendCommand"]
    resources = [
      "arn:${local.p}:ec2:${local.region}:${local.account}:instance/${var.wazuh_instance_id}",
      "arn:${local.p}:ssm:${local.region}::document/AWS-RunShellScript",
    ]
  }
  statement {
    sid = "ReadCommandOutput"
    # AWS doesn't support resource scoping for these two (service authorization reference).
    actions   = ["ssm:GetCommandInvocation", "ssm:ListCommandInvocations"]
    resources = ["*"]
  }

  # Stratus techniques. Every resource Stratus creates starts with "stratus-red-team".
  statement {
    sid       = "StratusCloudTrailStop"
    actions   = ["cloudtrail:*"]
    resources = ["arn:${local.p}:cloudtrail:${local.region}:${local.account}:trail/stratus-red-team-*"]
  }
  statement {
    sid       = "CloudTrailRead"
    actions   = ["cloudtrail:DescribeTrails", "cloudtrail:ListTrails"]
    resources = ["*"]
  }
  statement {
    sid     = "StratusBuckets"
    actions = ["s3:*"]
    resources = [
      "arn:${local.p}:s3:::stratus-red-team-*",
      "arn:${local.p}:s3:::stratus-red-team-*/*",
    ]
  }
  statement {
    sid       = "ListBuckets"
    actions   = ["s3:ListAllMyBuckets"]
    resources = ["*"]
  }
  # iam-create-admin-user: only the user with this exact name.
  statement {
    sid = "StratusAdminUser"
    actions = [
      "iam:CreateUser", "iam:DeleteUser", "iam:GetUser", "iam:TagUser",
      "iam:AttachUserPolicy", "iam:DetachUserPolicy", "iam:ListAttachedUserPolicies",
      "iam:CreateAccessKey", "iam:DeleteAccessKey", "iam:ListAccessKeys",
    ]
    resources = ["arn:${local.p}:iam::${local.account}:user/malicious-iam-user"]
  }
  # ec2-get-password-data: a throwaway role that only has ec2:Describe*.
  statement {
    sid = "StratusPasswordDataRole"
    actions = [
      "iam:CreateRole", "iam:DeleteRole", "iam:GetRole", "iam:TagRole", "iam:UpdateAssumeRolePolicy",
      "iam:PutRolePolicy", "iam:GetRolePolicy", "iam:DeleteRolePolicy", "iam:ListRolePolicies",
      "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole",
      "sts:AssumeRole", "sts:SetSourceIdentity",
    ]
    resources = ["arn:${local.p}:iam::${local.account}:role/stratus-red-team-*"]
  }
}

resource "aws_iam_role_policy" "ci" {
  name   = "detection-tests"
  role   = aws_iam_role.ci.id
  policy = data.aws_iam_policy_document.ci.json
}
