.PHONY: install lint test check demo evaluate serve ui-smoke docker clean

install:
	python -m pip install -e ".[dev]"

lint:
	ruff check src tests

test:
	pytest -q

check: lint test demo

demo:
	webaegis --workspace demo/.webaegis demo

evaluate:
	webaegis evaluate --out docs/benchmarks.md

serve:
	webaegis --workspace demo/.webaegis serve

ui-smoke:
	node scripts/ui_smoke.js http://127.0.0.1:8765

docker:
	docker compose up --build

clean:
	rm -rf demo .pytest_cache .ruff_cache
