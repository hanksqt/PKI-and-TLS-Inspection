# PKI and TLS Inspection Lab
# `make all` is the whole story: build PKI, build images, deploy, prove every
# scenario, scan, report, destroy. Every target is safe to run on its own.

TOPO    ?= tlslab.clab.yml
VENV    ?= .venv
TLSLAB  ?= $(VENV)/bin/tlslab
PY      ?= $(VENV)/bin/python
MODE    ?= both
GROUP   ?= core
ONLY    ?=
# containerlab is setuid for clab_admins members; CI passes CLAB="sudo containerlab".
CLAB    ?= containerlab

.PHONY: help preflight venv lint test pki pki-check stage policy policy-parse images images-check deploy redeploy wait \
        check-net check-web scenarios break slow scan report all destroy status clean \
        revoke crl-stale crl-fresh shell logs golden

help:
	@echo "make preflight   check WSL2, Docker, Containerlab, kernel modules, clock"
	@echo "make venv        create .venv with Python 3.13 and install tlslab[dev]"
	@echo "make test        unit tests only (no lab, no Docker)"
	@echo "make pki         build both PKIs into pki/out, then stage per node"
	@echo "make images      build the six lab images"
	@echo "make policy      lint and render policy/decryption.yaml into build/squid/"
	@echo "make deploy      stand up the lab"
	@echo "make scenarios   run scenarios (GROUP=core|routing|break|slow|all MODE=explicit|intercept|both)"
	@echo "make scan        run the certificate scanner on noc"
	@echo "make report      decryption log report from fw's access.log"
	@echo "make all         pki, images, policy, deploy, every scenario, scan, report, destroy"
	@echo "make destroy     tear the lab down"

preflight:
	bash scripts/preflight.sh

venv:
	uv venv --allow-existing --python 3.13 $(VENV)
	uv pip install --python $(PY) -e ".[dev]"

lint:
	$(VENV)/bin/ruff check .
	$(VENV)/bin/ruff format --check .
	shellcheck -e SC1091 $(wildcard scripts/*.sh lab/common.sh lab/nodes/*/*.sh)

test:
	$(PY) -m pytest

golden:
	$(TLSLAB) policy render policy/decryption.yaml -o tests/golden/policy.conf

pki:
	bash scripts/build_pki.sh
	bash scripts/stage_pki.sh

pki-check:
	bash scripts/check_pki.sh

stage:
	bash scripts/stage_pki.sh

policy:
	$(TLSLAB) policy lint policy/decryption.yaml
	@mkdir -p build/squid
	$(TLSLAB) policy render policy/decryption.yaml -o build/squid/policy.conf

# Squid parses the rendered include. It needs the files under their installed
# names (fw's start.sh installs them), so mount each one where squid.conf expects it.
policy-parse: policy
	docker run --rm \
	  -v $(CURDIR)/build/squid:/etc/squid/generated:ro \
	  -v $(CURDIR)/lab/nodes/fw/squid.conf:/etc/squid/squid.conf:ro \
	  -v $(CURDIR)/build/pki/fw/corp-inspect.crt:/etc/squid/pki/inspect.crt:ro \
	  -v $(CURDIR)/build/pki/fw/corp-inspect.key:/etc/squid/pki/inspect.key:ro \
	  -v $(CURDIR)/build/pki/fw/pub-root.crt:/etc/squid/pki/upstream-roots.pem:ro \
	  -v $(CURDIR)/build/pki/fw/pub-issuing.crt:/etc/squid/pki/foreign-intermediates.pem:ro \
	  -v $(CURDIR)/build/pki/fw/pub-issuing.crl.pem:/etc/squid/pki/pub-issuing.crl.pem:ro \
	  tlslab/fw squid -k parse -f /etc/squid/squid.conf
	@echo "PASS  policy-parse: Squid accepts build/squid/policy.conf"

images:
	docker build -t tlslab/base:latest     -f images/base/Dockerfile     images/base
	docker build -t tlslab/fw:latest       -f images/fw/Dockerfile       .
	docker build -t tlslab/web:latest      -f images/web/Dockerfile      images/web
	docker build -t tlslab/ca:latest       -f images/ca/Dockerfile       images/ca
	docker build -t tlslab/intranet:latest -f images/intranet/Dockerfile images/intranet
	docker build -t tlslab/client:latest   -f images/client/Dockerfile   .

images-check:
	docker run --rm tlslab/fw squid -v | grep -q 'Version 6'
	docker run --rm tlslab/fw squid -v | grep -q -- '--with-openssl'
	docker run --rm tlslab/fw tlslab-validator --help >/dev/null
	docker run --rm tlslab/ca step-ca version | grep -q '0\.30\.2'
	docker run --rm tlslab/intranet step version | grep -q '0\.31\.0'
	docker run --rm tlslab/client python -c 'import ssl,tlslab; assert hasattr(ssl.SSLSocket,"get_unverified_chain")'
	docker run --rm tlslab/web nginx -v 2>&1 | grep -q 'nginx/1\.24'
	@echo "PASS  images-check: all 7 image checks"

deploy:
	$(CLAB) deploy -t $(TOPO)

redeploy:
	$(CLAB) deploy -t $(TOPO) --reconfigure

wait:
	$(TLSLAB) lab wait --timeout 240

check-net:
	$(TLSLAB) lab check net

check-web:
	$(TLSLAB) lab check web

scenarios:
	@mkdir -p reports
	$(TLSLAB) lab scenarios --group $(GROUP) --mode $(MODE) $(if $(ONLY),--only $(ONLY)) \
	  --report reports/scenarios-$(GROUP).md

break:
	$(MAKE) scenarios GROUP=break MODE=explicit

slow:
	$(MAKE) scenarios GROUP=slow MODE=explicit

scan:
	@mkdir -p reports
	docker exec -u $$(id -u):$$(id -g) clab-tlslab-noc tlslab scan --inventory /lab/noc/inventory.yaml \
	  --out-dir /lab/reports --format json,md,html || true
	$(TLSLAB) lab check-scan reports/scan.json verify/expected_scan.yaml

report:
	@mkdir -p reports
	docker exec clab-tlslab-fw cat /var/log/squid/access.log > reports/access.log
	$(TLSLAB) report squid-log reports/access.log --out-dir reports

all: venv pki images policy deploy wait check-net check-web
	$(MAKE) scenarios GROUP=core MODE=both
	$(MAKE) scenarios GROUP=routing MODE=explicit
	$(MAKE) break
	$(MAKE) scan
	$(MAKE) report
	$(MAKE) destroy

revoke:
	bash scripts/revoke.sh $(NAME)

crl-stale:
	bash scripts/publish_crl.sh --stale

crl-fresh:
	bash scripts/publish_crl.sh

shell:
	docker exec -it clab-tlslab-$(NODE) bash

logs:
	docker logs --tail 100 clab-tlslab-$(NODE)

status:
	$(CLAB) inspect -t $(TOPO)

destroy:
	$(CLAB) destroy -t $(TOPO) --cleanup

clean: destroy
	rm -rf pki/out build reports/*.md reports/*.json reports/*.html reports/*.log
