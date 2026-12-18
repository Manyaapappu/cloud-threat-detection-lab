# Attack runs only: lab-data doubles as the attacker's machine inside the VPC.
# These paths exist only while enable_attack_paths = true.
locals {
  attack_paths = var.enable_attack_paths ? {
    ssh_to_app  = { from = "data", to = "app", port = 22, why = "SSH brute force against the app host" }
    web_to_app  = { from = "data", to = "app", port = 3000, why = "SQL injection against Juice Shop" }
    exfil_to_c2 = { from = "app", to = "data", port = 8080, why = "Data theft to the attacker listener" }
  } : {}
}

resource "aws_vpc_security_group_egress_rule" "attack_out" {
  for_each                     = local.attack_paths
  security_group_id            = aws_security_group.this[each.value.from].id
  referenced_security_group_id = aws_security_group.this[each.value.to].id
  description                  = "ATTACK LAB: ${each.value.why}"
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
}

resource "aws_vpc_security_group_ingress_rule" "attack_in" {
  for_each                     = local.attack_paths
  security_group_id            = aws_security_group.this[each.value.to].id
  referenced_security_group_id = aws_security_group.this[each.value.from].id
  description                  = "ATTACK LAB: ${each.value.why}"
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
}
