export AWS_PROFILE := lab-sandbox
export AWS_REGION  := us-west-2
TF := terraform -chdir=terraform/envs/sandbox

.DEFAULT_GOAL := help
.PHONY: help whoami bootstrap init plan apply stop start destroy test

help: ## Show this list
	@grep -E '^[a-z]+:.*##' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "%-10s %s\n", $$1, $$2}'

whoami: ## Check that I am signed in to the sandbox
	@aws sts get-caller-identity --query Arn --output text

bootstrap: whoami ## Create the Terraform state bucket (run once)
	terraform -chdir=terraform/bootstrap init
	terraform -chdir=terraform/bootstrap apply

init: ## Connect Terraform to the state bucket (needs backend.hcl)
	$(TF) init -backend-config=backend.hcl

plan: whoami ## Preview changes without making them
	$(TF) plan

apply: whoami ## Build or change the lab
	$(TF) apply

stop: whoami ## Stop running lab servers
	@aws ec2 describe-instances \
	  --filters Name=tag:Project,Values=lab Name=instance-state-name,Values=running \
	  --query 'Reservations[].Instances[].InstanceId' --output text \
	  | xargs aws ec2 stop-instances --instance-ids

start: whoami ## Start stopped lab servers
	@aws ec2 describe-instances \
	  --filters Name=tag:Project,Values=lab Name=instance-state-name,Values=stopped \
	  --query 'Reservations[].Instances[].InstanceId' --output text \
	  | xargs aws ec2 start-instances --instance-ids


destroy: whoami ## Delete everything Terraform built
	$(TF) destroy

test: ## Run all checks on all files
	pre-commit run --all-files
