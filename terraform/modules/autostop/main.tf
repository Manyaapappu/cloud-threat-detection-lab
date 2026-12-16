# Nightly safety net: EventBridge Scheduler calls EC2 StopInstances at 11 pm
# Pacific, so a forgotten lab costs at most one evening of compute.

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }
    # Only schedules in this account may use the role.
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_iam_role" "stopper" {
  name               = "${var.name}-nightly-stop"
  description        = "Used by the nightly schedule. Can only stop lab-tagged instances."
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

# Least privilege: one action, and only on instances tagged Project=lab.
# It cannot start, change or terminate anything.
data "aws_iam_policy_document" "stop_only" {
  statement {
    actions   = ["ec2:StopInstances"]
    resources = ["arn:${data.aws_partition.current.partition}:ec2:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:instance/*"]
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/Project"
      values   = ["lab"]
    }
  }
}

resource "aws_iam_role_policy" "stop_only" {
  name   = "stop-lab-instances"
  role   = aws_iam_role.stopper.id
  policy = data.aws_iam_policy_document.stop_only.json
}

resource "aws_scheduler_schedule" "nightly_stop" {
  #checkov:skip=CKV_AWS_297:The schedule holds only instance IDs, nothing secret; a KMS key adds $1/month
  name                         = "${var.name}-nightly-stop"
  description                  = "Stop all lab servers at 11 pm Pacific"
  schedule_expression          = var.schedule
  schedule_expression_timezone = var.timezone

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = "arn:aws:scheduler:::aws-sdk:ec2:stopInstances"
    role_arn = aws_iam_role.stopper.arn
    input    = jsonencode({ InstanceIds = var.instance_ids })

    retry_policy {
      maximum_retry_attempts = 3
    }
  }
}
