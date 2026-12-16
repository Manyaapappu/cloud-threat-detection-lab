# Public entry point for Juice Shop. Only created when enable_alb = true,
# because an idle ALB still costs about $0.03/hour.

resource "aws_lb" "this" {
  #checkov:skip=CKV_AWS_150:The ALB is created and destroyed per session by design (enable_alb)
  #checkov:skip=CKV_AWS_91:Short test sessions; Zeek on the app host records the same HTTP traffic. See docs/hardening-log.md
  name                       = "${var.name}-alb"
  load_balancer_type         = "application"
  internal                   = false
  subnets                    = var.public_subnet_ids
  security_groups            = [var.security_group_id]
  drop_invalid_header_fields = true # blocks HTTP request smuggling tricks
}

resource "aws_lb_target_group" "app" {
  name     = "${var.name}-juice-shop"
  port     = 3000
  protocol = "HTTP"
  vpc_id   = var.vpc_id

  health_check {
    path    = "/"
    matcher = "200"
  }
}

resource "aws_lb_target_group_attachment" "app" {
  target_group_arn = aws_lb_target_group.app.arn
  target_id        = var.app_instance_id
  port             = 3000
}

# Plain HTTP: no domain name means no TLS certificate. Accepted risk because the
# security group admits only my IP and the ALB exists only during test sessions.
resource "aws_lb_listener" "http" {
  #checkov:skip=CKV_AWS_2:No domain, so no TLS certificate; only my IP can connect. See docs/hardening-log.md
  load_balancer_arn = aws_lb.this.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
