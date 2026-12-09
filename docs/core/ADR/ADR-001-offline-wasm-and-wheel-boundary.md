# ADR-001: Pure-Python Core Wheel & Offline Pyodide Boundary

## Status
Accepted (2026-12-08)

## Context
BlastGraph must run identically in a local Python CLI, inside a browser without a backend server, and inside an AWS Lambda serverless pipeline without duplicating security logic.

## Decision
Package `blastgraph-core` as a zero-dependency pure-Python 3.12+ wheel (`py3-none-any.whl`) exposing an in-memory bytes API (`analyze_plan_bytes`), run inside a dedicated browser Web Worker using locally bundled Pyodide assets, and pin the exact wheel + SHA-256 inside `BlastGraph-Cloud`.

## Consequences
- Zero runtime supply-chain risk in core analysis.
- Deterministic byte-for-byte parity across local CLI, browser WASM, and Cloud Lambda.
- No live AWS discovery or runtime Python package downloads required after page boot.
