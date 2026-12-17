export AWS_PROFILE := lab-sandbox
export AWS_REGION  := us-west-2
TF := terraform -chdir=terraform/envs/sandbox

.DEFAULT_GOAL := help
.PHONY: help whoami bootstrap init plan apply stop start destroy test dashboard wazuh-password baselines venv sigma chainhunt-venv chainhunt-test chainhunt-eval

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

dashboard: whoami ## Open the Wazuh dashboard at https://localhost:8443 (Ctrl+C to close)
	@aws ssm start-session --target $$($(TF) output -json instance_ids | jq -r .wazuh) \
	  --document-name AWS-StartPortForwardingSession \
	  --parameters portNumber=443,localPortNumber=8443

wazuh-password: whoami ## Print the Wazuh dashboard admin password
	@aws ssm get-parameter --name /lab/wazuh/admin-password --with-decryption \
	  --query Parameter.Value --output text

baselines: whoami ## Two 90-minute baseline runs, then the lab stops itself
	scripts/run-baselines-detached.sh 90 baseline-$$(date +%Y%m%d-%H%M)-a baseline-$$(date +%Y%m%d-%H%M)-b

destroy: whoami ## Delete everything Terraform built
	$(TF) destroy

test: ## Run all checks on all files
	pre-commit run --all-files

venv: ## Create the project Python environment (.venv) with sigma-cli
	uv venv -q .venv && uv pip install -q --python .venv/bin/python sigma-cli==4.2.0 pysigma-backend-splunk==3.3.0

sigma: ## Validate the Sigma rules and convert them to Splunk SPL
	detections/sigma/convert.sh

chainhunt-venv: ## Create chainhunt/.venv with chainhunt, pytest and mypy
	cd chainhunt && uv venv -q .venv && uv pip install -q --python .venv/bin/python -e '.[dev]'

chainhunt-test: ## Run chainhunt's unit tests and type check
	cd chainhunt && .venv/bin/pytest -q && .venv/bin/mypy src/chainhunt

chainhunt-eval: ## Recall/precision on attack runs, false positives on baselines (writes data/reports)
	chainhunt/.venv/bin/chainhunt evaluate --baselines data/runs/baseline-00[123] --attacks data/runs/attack-00[12] --out data/reports
