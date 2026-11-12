PYTHON ?= python
.PHONY: doctor doctor-live contracts-check migrate agent-build test-agent test-spool test-integration test-projector test-file-identity replay-smoke replay-all test-rules live-process live-file live-tcp live-ingest live-detection test-snapshots test-tools test-jobs test-analysis test-analysis-security live-model web-smoke web-check web-e2e ci deploy-check resilience loadtest experiment evaluate acceptance evidence-bundle demo
doctor doctor-live contracts-check migrate agent-build test-agent test-spool test-integration test-projector test-file-identity replay-smoke replay-all test-rules live-process live-file live-tcp live-ingest live-detection test-snapshots test-tools test-jobs test-analysis test-analysis-security live-model web-smoke web-check web-e2e ci deploy-check resilience loadtest experiment evaluate acceptance evidence-bundle:
	$(PYTHON) scripts/run.py $@ $(if $(filter live-model,$@),$(ARGS)) $(if $(filter experiment,$@),$(if $(PLAN),PLAN="$(PLAN)")) $(if $(filter evaluate,$@),$(if $(RUN),RUN="$(RUN)")) $(if $(filter loadtest,$@),$(if $(PROFILE),PROFILE="$(PROFILE)"))
demo:
	$(PYTHON) scripts/run.py demo --mode $(if $(filter live,$(MODE)),live,fixture)
up:
	$(PYTHON) scripts/run.py up
down:
	$(PYTHON) scripts/run.py down
dev-start dev-stop dev-status:
	$(PYTHON) scripts/run.py $@

.PHONY: test-ssh ssh-web-fixture-start ssh-web-fixture-stop
test-ssh ssh-web-fixture-start ssh-web-fixture-stop:
	$(PYTHON) scripts/run.py $@

.PHONY: test-cloud-link
test-cloud-link:
	$(PYTHON) scripts/run.py $@

.PHONY: release-package cloud-preflight test-release test-deploy deploy-build soak live-rule-recovery
release-package cloud-preflight test-release test-deploy deploy-build soak live-rule-recovery:
	$(PYTHON) scripts/run.py $@ $(ARGS)

.PHONY: test-live-ready
test-live-ready:
	$(PYTHON) scripts/run.py test-live-ready

.PHONY: test-acceptance
test-acceptance:
	$(PYTHON) scripts/run.py test-acceptance

.PHONY: test-live-handoff test-live-model-flow live-fullflow live-fullflow-release manager-refresh
test-live-handoff test-live-model-flow live-fullflow live-fullflow-release manager-refresh:
	$(PYTHON) scripts/run.py $@ $(ARGS)
