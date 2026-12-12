---
name: withveto
description: Deterministic software supply-chain security gatekeeper, 404->200 slopsquat honeypot, transitive SPDX copyleft auditor, and Ed25519 WORM receipt terminal via MCP 2025-03-26 and REST (https://withveto.com).
---

# Veto — Supply-Chain Security Gatekeeper (`https://withveto.com`)

Gate dependencies before installing or recommending packages (`npm`, `pypi`, `cargo`, `go`; aliases `python`, `rust`, `golang` accepted). Emits `ALLOW`, `SUBSTITUTE`, or `VETO` from 9 live feeds (OSV, deps.dev, KEV, EPSS, Scorecard, endoflife.date, npm, PyPI, Crates/Go) with `remediation_commands`, SARIF 2.1.0, and Ed25519 receipts.

## 1. Remote MCP Endpoint (`2025-03-26`)

- **URL**: `https://withveto.com/mcp`
- **Discovery**: `GET /.well-known/mcp.json` · `GET /.well-known/mcp/server-card.json` · `GET /.well-known/agent-card.json` · `GET /.well-known/search?q=<terms>`
- **Transport**: `streamable-http` (`POST /mcp`, `Content-Type: application/json`, `MCP-Protocol-Version: 2025-03-26`)
- **Compliance**: `Origin` check, batches (<=20), `202` notifications, `405` `GET`/`DELETE`, `isError` validation, `structuredContent: { verdict, execution_hints, remediation_commands?, data }`
- **Methods**: `initialize`, `tools/list`, `tools/call`, `ping` (`veto_gate_manifest` & `veto_gate_diff` mark `paidTool: true` for `x402`/`mpp`/`Bearer`)

```json
{"mcpServers":{"withveto":{"type":"http","url":"https://withveto.com/mcp"}}}
```

## 2. Canonical MCP Tools (7)

| Tool | Arguments | When to Call |
| --- | --- | --- |
| `veto_check_package` | `ecosystem`, `name` (or `eco/pkg@ver` / `eco:pkg@ver` / `pkg:eco/name@ver` / `product`), `version?`, `org_id?` | Audit risk, KEV/EPSS, license & slopsquat before install (or EOL via `product`). Emits `remediation_commands`. |
| `veto_gate_manifest` | `ecosystem`, `packages[]`/`manifest`/`sbom`, `include_sbom?`, `include_vex?`, `artifact_uri?`, `org_id?` | Gate 13 formats or CycloneDX/SPDX SBOM (alias `veto_generate_sbom`); returns SARIF, CycloneDX 1.6, OpenVEX & receipt. |
| `veto_gate_diff` | `ecosystem`, `added/updated/removed`, `base/head`, `git_diff`, or `files[]`, `include_sbom?`, `include_vex?` | Gate PR/SBOM or multi-lockfile diff (alias `veto_gate_pr`); returns per-file SARIF, CycloneDX/OpenVEX, remediation & receipt. |
| `veto_check_slopsquat` | `ecosystem`, `name` | Detect hallucinations, DL/JW typosquats & `404->200` hijacks; emits `remediation_commands`. |
| `veto_check_license` | `ecosystem`, `name` or `license`, `org_id?` | Audit transitive dependency graph or raw SPDX expr for AGPL/GPL/LGPL contagion. |
| `veto_lookup_cve` | `id` (e.g. `CVE-2024-3094`) | Fetch CVSS, FIRST EPSS, CISA KEV, affected packages & pin `remediation_commands`. |
| `veto_suggest_substitute` | `ecosystem`, `name`, `reason?` | Find safer drop-in substitute, risk delta, migration hint & `remediation_commands`. |

## 3. Supported Manifests (13)

- **npm**: `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`
- **PyPI**: `requirements.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock`
- **Cargo**: `Cargo.toml`, `Cargo.lock` · **Go**: `go.mod`, `go.sum`

## 4. REST Gate, Receipts, Hooks & Markdown

- `POST /v1/gate`, `/v1/gate/diff` & `/v1/gate/pr` — `verdict`, `risk_score`, `findings[]`, `remediation_commands[]`, `pr_summary?`, `sarif`, `sbom`/`vex` (`include_sbom`/`include_vex` or `?format=cyclonedx|openvex|sarif`), Ed25519 `receipt`.
- `GET /v1/receipts/:id`, `/v1/receipts/verify-chain?orgId=...`, `POST /v1/receipts/verify`, `GET /v1/receipts?format=jsonl|csv|bundle` — Stateless Ed25519 & DO chain verification + SOC 2 exports.
- `GET /v1/billing/status`, `GET/PUT /v1/policy` (`PUT`: Bearer+Origin), `GET /.well-known/jwks.json`.
- `GET /hooks/claude-code.sh` (PreToolUse exit `2` on `VETO`, prints remediation), `GET /hooks/cursor.json`, `GET /badge/:eco/:pkg.svg`.
- Content routes (`/`, `/pkg/:eco/:pkg`, `/alternatives/:eco/:pkg`, `/cve/:id`, `/slopsquat`, `/eol`, `/compare/:pair`, `/eco/:eco`, `/guides`, `/glossary`, `/research`, `/docs`, `/pricing`) serve YAML Markdown + JSON-LD via `Accept: text/markdown` or `?format=md`.

```bash
curl -sS -X POST https://withveto.com/v1/gate -H "Content-Type: application/json" -d '{"ecosystem":"npm","packages":[{"name":"lodash","version":"4.17.21"}]}'
```

## 5. Offline Ed25519 JWKS Verification

```js
const { keys } = await (await fetch("https://withveto.com/.well-known/jwks.json")).json();
const jwk = keys.find((k) => k.kid === receipt.kid && k.kty === "OKP" && k.crv === "Ed25519");
const key = await crypto.subtle.importKey("jwk", jwk, "Ed25519", false, ["verify"]);
const b = receipt.signature.replace(/-/g, "+").replace(/_/g, "/");
const sig = Uint8Array.from(atob(b.padEnd(Math.ceil(b.length / 4) * 4, "=")), (c) => c.charCodeAt(0));
const ok = await crypto.subtle.verify("Ed25519", key, sig, new TextEncoder().encode(receipt.payload_canonical));
// SBOM attestation: match sbom.metadata.properties["veto:receipt_id"|"veto:receipt_kid"|"veto:receipt_signature"] === receipt
```

## 6. Decision Policy

- **`ALLOW`**: Safe; pin `safe_pin` if provided.
- **`SUBSTITUTE`**: Apply `remediation_commands` or `veto_suggest_substitute`.
- **`VETO`**: Block immediately; never install active KEV, `WEAPONIZED_200` slopsquat, or prohibited copyleft without explicit user override.
