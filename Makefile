.PHONY: check doctor bootstrap test p0-node p0-up p0-kyverno p0-ecr p0-attest p0-admission p0-negatives p0-adversarial p0-expired
check:
	python3 scripts/check_docs.py

doctor:
	python3 scripts/doctor.py

bootstrap:
	python3 scripts/bootstrap_tools.py
	uv venv --allow-existing --python 3.12.16 .tools/venv
	uv pip sync --require-hashes --python .tools/venv/bin/python requirements-dev.lock
	uv pip install --no-deps --no-build-isolation --python .tools/venv/bin/python -e .

test:
	.tools/venv/bin/python -m unittest discover -s tests/unit -v
	.tools/venv/bin/python -m unittest discover -s tests/contract -v

p0-node:
	python3 scripts/p0_lab.py node

p0-up:
	python3 scripts/p0_lab.py up $(P0_PRIVILEGE_FLAG)

p0-kyverno:
	python3 scripts/p0_lab.py kyverno

p0-ecr:
	.tools/venv/bin/python scripts/p0_ecr.py

p0-attest:
	.tools/venv/bin/python scripts/p0_attestation.py

p0-admission:
	.tools/venv/bin/python scripts/p0_admission.py

p0-negatives:
	.tools/venv/bin/python scripts/p0_negatives.py

p0-adversarial:
	.tools/venv/bin/python scripts/p0_adversarial.py

p0-expired:
	.tools/venv/bin/python scripts/p0_admission.py --expired

.PHONY: p4-qualify
p4-qualify:
	.tools/venv/bin/python tests/integration/p4_fresh.py $(P4_PRIVILEGE_FLAG)

.PHONY: demo-keys sign-demo policy-test
demo-keys:
	.tools/venv/bin/python scripts/p5_demo_keys.py

sign-demo:
	.tools/venv/bin/python scripts/p5_demo_keys.py --sign-demo

policy-test:
	.tools/venv/bin/python tests/integration/p5_admission.py

.PHONY: controls
controls:
	.tools/venv/bin/python scripts/p6_controls.py

.PHONY: p7-capture
p7-capture:
	.tools/venv/bin/python tests/integration/p7_capture.py

.PHONY: p7-scale
p7-scale:
	.tools/venv/bin/python tests/integration/p7_scale.py

.PHONY: demo down reset-demo
demo:
	.tools/venv/bin/python scripts/p7_demo.py $(P7_PRIVILEGE_FLAG) $(if $(RUN_ID),--run-id "$(RUN_ID)") $(if $(NODE_RECORD),--node-record "$(NODE_RECORD)")

down:
	.tools/venv/bin/python scripts/p7_lab.py down --run-id "$(RUN_ID)"

reset-demo:
	.tools/venv/bin/python scripts/p7_lab.py reset --run-id "$(RUN_ID)" --new-run-id "$(NEW_RUN_ID)" $(P7_PRIVILEGE_FLAG) $(if $(NODE_RECORD),--node-record "$(NODE_RECORD)")
