# rax-cli

Standalone, zero-dependency CLI (`v0.9.1`) for least-privilege Azure Entra tenant onboarding, encrypted bundle packaging, diagnostics, and verification.

- **Zero runtime dependencies**: single static Go binary — no Python, no Node.js, no `az` CLI required.
- **Standard Browser OAuth 2.0 + PKCE (`S256`) & Device Code**: `--auth auto` uses native RFC 8252 browser sign-in on desktop (works with Entra Conditional Access policies that block Device Code Flow, Passkeys, and FIDO2), and falls back to Device Code Flow on SSH/headless/agent runs.
- **Strictly zero plaintext secret on disk**: onboarding bundles are always sealed in memory using **RSA-OAEP-256 + AES-256-GCM** with AAD binding (`keyId: rax-onboard-v1`) and written `0600` to `~/Downloads/rax-cli/rax-<account>-<local-timestamp>.rax.enc.json` (auto-embedding readable tenant display name, domain slug, and local timestamp). Plaintext export is disabled.
- **Least-privilege RBAC only**: supports `--freeze-role custom` (default: 4 ARM read-only roles + minimal `Rax Foundry Freeze Operator` custom role with explicit `notActions` blocking `delete`, `listKeys/action`, `regenerateKey/action`, and `dataActions: []`) or `--freeze-role none` (absolute zero-write ARM read-only). Broad built-in Contributor roles are never assigned.
- **Automated credential hygiene**: auto-prunes expired `rax-managed-*` credentials on onboard/rotate (plus optional `--prune-old-secrets` to revoke superseded active managed secrets after verified minting).
- **Bilingual CLI (`zh` / `en` / `auto`)**: auto-detects system locale, supports per-run `--lang <zh|en|auto>`, and persists preferences via `rax lang` / `rax config lang`.
- **Version Compatibility Policy**: every release publishes `release-policy.json` (`regular` non-blocking update hint vs `mandatory` upgrade enforcement with exit code `5` / `UPGRADE_REQUIRED` when below `minSupportedVersion`), resolved via rate-limit-free GitHub redirects.
- **AI Agent-Ready**: `--agent` NDJSON event streaming, `rax agent-info` machine-readable schema, `rax doctor --json` preflight, `rax logs bundle --json` redacted diagnostics, and standardized exit codes (`0/1/2/3/4/5`).
- **Platforms**: macOS (`arm64` / `amd64`) via Homebrew, Linux (`amd64` / `arm64`) via install script or GitHub Releases.

## Install & Upgrade

### macOS (Homebrew)

```bash
brew install larrykoo711/tap/rax
# Upgrade later:
brew upgrade larrykoo711/tap/rax
```

### Linux

```bash
curl -fsSL https://raw.githubusercontent.com/larrykoo711/rax-cli/main/install.sh | sh
# Upgrade later:
rax upgrade
```

## Quick Start

### 1. Onboard an Azure Tenant (Browser OAuth+PKCE or Device Code → Encrypted Bundle)

`--slug` is optional — when omitted, `rax` auto-derives a clean slug from the tenant's `*.onmicrosoft.com` domain.

```bash
# Dry-run plan (zero Azure writes)
rax azure onboard

# Live onboarding (auto browser OAuth+PKCE on desktop, Device Code on SSH/agent):
# 4 ARM read roles + minimal Foundry freeze toggle custom role
rax azure onboard --secret-days 365 --apply

# Absolute zero-write mode (strictly 4 ARM read roles only):
rax azure onboard --freeze-role none --secret-days 365 --apply

# Force Device Code flow or print browser URL without auto-opening:
rax azure onboard --auth device-code --secret-days 365 --apply
rax azure onboard --auth browser --no-browser --secret-days 365 --apply

# Specify an explicit slug and prune superseded active managed secrets:
rax azure onboard --slug contoso --secret-days 365 --prune-old-secrets --apply
```

Upload the generated `~/Downloads/rax-cli/rax-<slug>-*.rax.enc.json` encrypted bundle in Rax Console.

### 2. Language & Local Preferences

```bash
rax --lang en azure onboard
rax --lang zh doctor
rax lang [zh|en|auto]
rax config lang zh
```

### 3. Redacted Diagnostic Logs

```bash
rax logs
rax logs bundle --json
```

### 4. AI Agent Readiness

```bash
rax agent-info
rax doctor --json
rax azure onboard --secret-days 365 --agent --apply
```

### 5. List & Validate Encrypted Bundle Envelopes

```bash
rax azure ls
rax azure verify --bundle ~/Downloads/rax-cli/rax-contoso-*.rax.enc.json --json
```
