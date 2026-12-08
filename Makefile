.PHONY: test lint demo eval eval-quick docker bronze

test:
	uv run pytest -q

lint:
	uvx ruff check .

demo:
	uv run python scripts/demo.py

eval:
	uv run python scripts/eval.py --configs passthrough,naive,aegis --sets public,dev,heldout

eval-quick:
	uv run python scripts/eval.py --configs aegis --sets public,dev --templates quick

docker:
	docker build -t aegis-broker .

bronze:
	cd sentinel-sandbox && uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
