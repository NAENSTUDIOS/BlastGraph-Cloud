# Threat Model — BlastGraph

| Threat | Mitigation |
|---|---|
| Malformed / deeply nested JSON DoS | Strict UTF-8 decode, `5 MiB` cap, iterative bracket depth scanner (`<= 64`), `<= 2000` `resource_changes`. |
| Duplicate JSON key smuggling | Custom `object_pairs_hook` rejecting duplicate object keys at every depth (`DUPLICATE_JSON_KEY`). |
| Graph / solver combinatorial exhaustion | Hard bounds on nodes (`2000`), edges (`10000`), hops (`8`), paths (`200`), and exact solver steps (`50000`) with greedy fallback. |
| Secret leakage into reports or console | Immediate ingestion redaction (`*_sensitive` + high-risk keys/tokens); zero raw plan echoing in errors or UI state. |
| Hostile HTML/XSS in imported reports | Schema + size checks (`10 MiB`), WebCrypto SHA-256 verification, strict React text rendering (zero `dangerouslySetInnerHTML`). |
| Accidental cloud/network execution | Zero third-party runtime deps; AST CI test banning `boto3`, `botocore`, `requests`, `urllib`, `socket`, and `subprocess`. |
