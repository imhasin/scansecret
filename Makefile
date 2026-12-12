PY ?= python

.PHONY: test coverage benchmark

test:
	$(PY) -m pytest -q

coverage:
	$(PY) -m pytest -q --cov=scansecret --cov-report=term-missing --cov-fail-under=80

# synthetic corpus (format/metadata coverage + hostile files), default profile and the narrowing flags, detect-secrets baseline
benchmark:
	$(PY) bench/make_corpus.py bench/.corpus
	$(PY) bench/run_bench.py bench/.corpus --out bench/results.json
