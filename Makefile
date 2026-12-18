# Makefile for injscan — one command set for a human and a coding agent.
# Compatible with GNU Make 3.81 (macOS): no .ONESHELL, != or other newer-version features.

PY ?= python3
VENV := .venv
VPY := $(VENV)/bin/python
VPIP := $(VENV)/bin/pip
PKG := injscan
COVERAGE_MIN := 85
DIST := dist/injscan.zip

.PHONY: help install lint typecheck test test-noinstall test-matrix coverage check secrets demo demo-noinstall live-smoke package clean

help:
	@echo "make install         create .venv and install dev dependencies"
	@echo "make check           ALL gates: lint, typecheck, coverage >= $(COVERAGE_MIN)%, secret scan"
	@echo "make test            tests (in .venv, pytest)"
	@echo "make test-noinstall  tests without installation (stdlib unittest)"
	@echo "make demo            offline demo without a key and network"
	@echo "make live-smoke      run against the real key from the environment or .env"
	@echo "make package         submission archive from the git-tracked files"

# --- installation -----------------------------------------------------------

install: $(VENV)/bin/python

$(VENV)/bin/python: requirements-dev.txt
	$(PY) -m venv $(VENV)
	$(VPIP) install --quiet --upgrade pip
	$(VPIP) install --quiet -r requirements-dev.txt
	@touch $(VENV)/bin/python

# --- quality gates ---------------------------------------------------------

lint: $(VENV)/bin/python
	$(VPY) -m ruff check $(PKG) tests scripts

typecheck: $(VENV)/bin/python
	$(VPY) -m mypy $(PKG) tests scripts

test: $(VENV)/bin/python
	$(VPY) -m pytest -q

test-noinstall:
	$(PY) -m unittest discover -s tests -t .

test-matrix:
	@for py in python3.11 python3.14 python3.15; do \
		if command -v $$py >/dev/null 2>&1; then \
			echo "== $$py ($$($$py --version 2>&1))"; \
			$$py -m unittest discover -s tests -t . 2>&1 | tail -n 3; \
		fi; \
	done

coverage: $(VENV)/bin/python
	$(VPY) -m pytest -q --cov=$(PKG) --cov-report=term-missing --cov-fail-under=$(COVERAGE_MIN)

secrets: $(VENV)/bin/python
	@git ls-files -zco --exclude-standard | $(VPY) scripts/secret_scan.py

check: lint typecheck coverage secrets
	@echo "ALL CHECKS PASSED"

# --- run ---------------------------------------------------------------------

demo: $(VENV)/bin/python
	$(VPY) -m $(PKG) demo

demo-noinstall:
	$(PY) -m $(PKG) demo

live-smoke: $(VENV)/bin/python
	$(VPY) -m $(PKG) analyze examples/confirmed_tool_directive.txt
	$(VPY) -m $(PKG) analyze examples/clean_support_email.txt
	$(VPY) -m $(PKG) analyze examples/suspected_newsletter_quote.txt

# --- submission ----------------------------------------------------------------

package:
	@test -n "$$(git ls-files)" || { echo "no tracked files"; exit 1; }
	mkdir -p dist
	git archive --format=zip --prefix=injscan/ -o $(DIST) HEAD
	@echo "archive: $(DIST) ($$(git rev-parse --short HEAD))"

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
