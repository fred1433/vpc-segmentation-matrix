PY ?= .venv/bin/python
BATFISH ?= segmatrix-batfish

.PHONY: setup lab matrix aws-export batfish-up batfish-down aws site test all clean-lab

setup:
	python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt

lab:            ## three zones, eight trials, raw outputs in evidence/
	docker build -q -t seglab:1 lab/ >/dev/null
	docker run --rm --privileged --network none -v "$(CURDIR)":/work seglab:1 python3 lab/run_lab.py

matrix:         ## results/matrix.json from stored outputs only
	$(PY) -m segmatrix.lab_matrix

aws-export:     ## synthetic export with moto (AWS emulator), no account
	$(PY) aws_model/make_export.py

batfish-up:     ## Batfish listens on 127.0.0.1 only
	docker run -d --rm --name $(BATFISH) -p 127.0.0.1:9996:9996 -p 127.0.0.1:9997:9997 batfish/batfish@sha256:7909378197c5a3974f2e8180af58cef0ca17b74d1cd9ba39f2d1fddb64737e55 >/dev/null
	@echo "waiting for Batfish"; for i in $$(seq 1 60); do curl -s -o /dev/null 127.0.0.1:9996 && break; sleep 2; done

batfish-down:
	-docker stop $(BATFISH) >/dev/null

aws:            ## needs batfish-up
	@curl -s -o /dev/null 127.0.0.1:9996 || { echo "Batfish is not answering on 127.0.0.1:9996. Run: make batfish-up"; exit 1; }
	$(MAKE) aws-export
	$(PY) -m segmatrix.aws_batfish

site:
	$(PY) -m segmatrix.site_data

test:
	$(PY) -m pytest -q tests

all: lab matrix aws site test
