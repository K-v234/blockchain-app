# ShadowChain Outcome Assurance (first slice, synthetic data only)

See [status and limits](../docs/ENGINEERING_STATUS.md).

## Run
    cp .env.example .env     # set both values; the key is 64 hex characters: openssl rand -hex 32
    docker compose up --build
    python -m scripts.demo http://127.0.0.1:8000 demo-output
    python -m shadowchain.verify demo-output/bundle.json demo-output/trust.json
    python -m shadowchain.verify demo-output/tampered.json demo-output/trust.json   # must fail

Screens: http://127.0.0.1:8000/ui (the demo prints a login). API reference: /docs.

## Tests
    python -m unittest discover -s tests -t .
    TEST_DATABASE_URL=postgresql+psycopg://... python -m unittest tests.test_shadowchain   # drops all tables
