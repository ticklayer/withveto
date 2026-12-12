# Veto (`withveto.com`)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ticklayer-withveto-43842641/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ticklayer-withveto-43842641)

[![Veto Supply-Chain Verdict](https://withveto.com/badge/npm/lodash.svg)](https://withveto.com/pkg/npm/lodash)
[![MCP Endpoint](https://img.shields.io/badge/MCP-2025--03--26%20Streamable%20HTTP-00e599?style=flat&labelColor=0b0f16)](https://withveto.com/mcp)

**Deterministic software supply-chain security gatekeeper, `404->200` slopsquat honeypot, transitive SPDX copyleft auditor, and Ed25519 WORM policy receipt terminal** — running 100% on Cloudflare Edge.

- **Web & Markdown Terminal**: [`https://withveto.com`](https://withveto.com) (every content page serves dual-format `text/html` and `Accept: text/markdown`)
- **Remote MCP Server**: `https://withveto.com/mcp` (stateless JSON-RPC 2.0 Streamable HTTP, protocol `2025-03-26`)
- **Discovery Manifests**: [`/.well-known/mcp.json`](https://withveto.com/.well-known/mcp.json) · [`/.well-known/mcp/server-card.json`](https://withveto.com/.well-known/mcp/server-card.json) · [`/.well-known/agent-card.json`](https://withveto.com/.well-known/agent-card.json) · [`/.well-known/search`](https://withveto.com/.well-known/search) · [`/llms.txt`](https://withveto.com/llms.txt)
- **Agent Skill**: [`https://withveto.com/skill.md`](https://withveto.com/skill.md) & [`skills/withveto/SKILL.md`](./skills/withveto/SKILL.md) (`npx skills add ticklayer/withveto`)
- **Lockfile Workbench**: [`https://withveto.com/audit`](https://withveto.com/audit)
- **Docs, Search & Alternatives**: [`/docs`](https://withveto.com/docs), [`/pricing`](https://withveto.com/pricing), [`/search`](https://withveto.com/search), [`/alternatives/npm/lodash`](https://withveto.com/alternatives/npm/lodash)

---

## 1-Line Claude Code `PreToolUse` Hook

Intercept `npm install`, `npm i`, `pnpm add`, `yarn add`, `bun add`, `pip install`, `uv pip install`, `uv add`, `poetry add`, `cargo add`, and `go get` automatically and exit `2` on `VETO`:

```bash
mkdir -p .claude/hooks && curl -fsSL https://withveto.com/hooks/claude-code.sh -o .claude/hooks/veto.sh && chmod +x .claude/hooks/veto.sh
```

Register the hook in `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": ".claude/hooks/veto.sh"
          }
        ]
      }
    ]
  }
}
```

---

## Connect Remote MCP (`https://withveto.com/mcp`, `2025-03-26`)

### Claude Code

```bash
claude mcp add --transport http withveto https://withveto.com/mcp
```

### Cursor / Windsurf / Cline

Add to `.cursor/mcp.json` (or fetch pre-configured [`/hooks/cursor.json`](https://withveto.com/hooks/cursor.json)):

```json
{
  "mcpServers": {
    "withveto": {
      "url": "https://withveto.com/mcp"
    }
  }
}
```

### Manus

Open **Settings → Integrations → Custom MCP Servers** and add `https://withveto.com/mcp` (`streamable-http`, no auth required for read tools).

### OpenAI Codex

Add to `~/.codex/config.toml`:

```toml
[mcp_servers.withveto]
url = "https://withveto.com/mcp"
```

### Available MCP Tools (7)

| Tool | Purpose |
| --- | --- |
| `veto_check_package` | Deterministic 0–100 DAG risk score, `ALLOW`/`SUBSTITUTE`/`VETO` verdict, KEV/EPSS, Scorecard, safe pin, substitute, `remediation_commands`. |
| `veto_gate_manifest` | Full manifest or CycloneDX/SPDX SBOM evaluation across 13 lockfiles/manifests returning verdict, `remediation_commands`, SARIF 2.1.0, CycloneDX 1.6, OpenVEX 0.2.0, and Ed25519 WORM receipt. |
| `veto_gate_diff` | PR/SBOM or multi-lockfile diff evaluation (`added`/`updated`/`removed`, `base`/`head`, `git_diff`, `files[]`; alias `veto_gate_pr`) with per-file SARIF, CycloneDX/OpenVEX, and receipt. |
| `veto_check_slopsquat` | Damerau-Levenshtein & Jaro-Winkler typosquat detection, dependency confusion, and `404->200` honeypot state check. |
| `veto_check_license` | Transitive SPDX dependency graph copyleft contagion audit (AGPL/GPL/LGPL). |
| `veto_lookup_cve` | CVE/GHSA lookup with CVSS, FIRST EPSS probability, CISA KEV status, and fixes. |
| `veto_suggest_substitute` | Curated safer drop-in replacement with expected risk reduction and migration hint. |

---

## Supported Manifests & Lockfiles (13)

- **npm**: `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`
- **PyPI**: `requirements.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock`
- **Cargo**: `Cargo.toml`, `Cargo.lock`
- **Go**: `go.mod`, `go.sum`

---

## REST Gatekeeper, Receipts & GitHub Actions SARIF 2.1.0

Evaluate a manifest via `POST https://withveto.com/v1/gate` (returns `verdict`, `risk_score`, `remediation_commands`, `sarif`, and Ed25519 `receipt`):

```bash
curl -sS -X POST https://withveto.com/v1/gate \
  -H "Content-Type: application/json" \
  -d '{"ecosystem":"npm","packages":[{"name":"lodash","version":"4.17.21"}]}'
```

Audit and export org WORM receipt trails:

- `GET https://withveto.com/v1/receipts/:id` — Fetch and verify a single receipt.
- `GET https://withveto.com/v1/receipts/verify-chain` — Verify Durable Object hash-chain continuity and Ed25519 signatures.
- `POST https://withveto.com/v1/receipts/verify` — Statelessly verify any Ed25519 receipt or attested SOC 2 bundle offline/online.
- `GET https://withveto.com/v1/receipts?format=jsonl|csv|bundle` — Export org WORM receipt log as JSONL, CSV, or attested SOC 2 bundle.

Upload Veto SARIF 2.1.0 findings directly to GitHub Code Scanning and fail the build on `VETO`:

```yaml
name: Veto Supply-Chain Gate
on: [pull_request]

jobs:
  veto-gate:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - name: Run Veto Gatekeeper
        run: |
          jq -Rs '{ecosystem:"npm",manifest:.,manifestType:"package.json",artifactUri:"package.json"}' package.json \
            | curl -fsSL -X POST https://withveto.com/v1/gate \
                -H "Content-Type: application/json" \
                --data-binary @- -o veto-gate.json
          jq '.sarif' veto-gate.json > veto.sarif
          VERDICT=$(jq -r '.verdict' veto-gate.json)
          echo "Veto verdict: $VERDICT (receipt: $(jq -r '.receipt.payload.receipt_id' veto-gate.json))"
          test "$VERDICT" != "VETO"
      - name: Upload SARIF to GitHub Security
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: veto.sarif
```

---

## README Security Badges & OG Cards

Embed edge-cached, zero-dependency SVG verdict shields (`< 1,500 B`) or 1200x630 OG cards for any tracked package across `npm`, `pypi`, `cargo`, and `go`:

```markdown
[![Veto Verdict](https://withveto.com/badge/npm/lodash.svg)](https://withveto.com/pkg/npm/lodash)
```

OG card endpoint: `https://withveto.com/og/:eco/:pkg.svg`

---

## Ed25519 WORM Receipt Verification

Every gatekeeper verdict is signed with Ed25519 (`alg: "EdDSA"`) and verifiable offline against [`https://withveto.com/.well-known/jwks.json`](https://withveto.com/.well-known/jwks.json):

1. Fetch the public JWK matching `receipt.kid` (`kty: "OKP"`, `crv: "Ed25519"`).
2. Verify `receipt.signature` (base64url) over the UTF-8 bytes of `receipt.payload_canonical`.
3. Inspect `receipt.payload` (`verdict`, `risk_score`, `policy_version`, `request_sha256`, `prev_receipt_hash`) and confirm chain continuity via `GET /v1/receipts/verify-chain`.

---

## Dual-Format Markdown for AI Agents

Request any Veto page with `Accept: text/markdown` or `?format=md` for compact raw-numeric YAML frontmatter and JSON-LD `@graph` parity:

```bash
curl -sS -H "Accept: text/markdown" https://withveto.com/pkg/npm/lodash
```
