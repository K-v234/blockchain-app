# Repository inventory (at the start of this slice)

| Path | What it is | Inspected |
|---|---|---|
| app.py, templates/, node_sync.py | Legacy Flask coin prototype | yes |
| static/elliptic.min.js | Vendored signing library | behaviour tested only |
| chain.json, utxos.json | Legacy runtime data | partly |
| experiments/settlement_evidence/ | Signed receipts and hash-linked log | core and demo; tests run |
| assurance/ | Outcome resolver and single-tenant API | yes |
| docs/ (plan, decisions, threat model) | Research documents | yes |
| docs/research/, PROTOCOL_THESIS.md | Research documents | **not read** |
| shadowchain-local | Submodule link without .gitmodules | content unavailable |
| render.yaml, requirements.txt, test.txt, .gitignore | Configuration | yes |

This is therefore not an exhaustive audit.
