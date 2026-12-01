# rax-cli

Standalone, zero-dependency CLI (`v0.8.1`) for [Rax](https://rax.72ray.com) cloud tenant onboarding, diagnostics, and verification.

- **Zero runtime dependencies**: single static Go binary — no Python, no Node.js, no `az` CLI required.
- **Zero plaintext secret on disk**: onboarding bundles are sealed in memory using **RSA-OAEP-256 + AES-256-GCM** with Rax's platform public key (`keyId: rax-onboard-v1`) and saved to `~/Downloads/rax-cli/rax-<slug>-<timestamp>.rax.enc.json` (`0600`). Only Rax Console can decrypt `clientSecret`.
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

### 1. Onboard an Azure Tenant (Native Device Code → Encrypted Bundle)

`--slug` is optional — when omitted, `rax` auto-derives a clean slug from the tenant's `*.onmicrosoft.com` domain.

```bash
# Dry-run plan (zero Azure writes; --slug optional)
rax azure onboard

# Live onboarding: Device Code login -> auto-derive slug (or pass --slug)
# -> auto-discover enabled subscriptions
# -> create single-tenant SP + 4 read roles + custom least-privilege freeze role
# -> self-verify in memory -> save encrypted bundle to ~/Downloads/rax-cli/
rax azure onboard --secret-days 365 --apply

# Or specify an explicit slug:
rax azure onboard --slug hailiang01 --secret-days 365 --apply
```

Upload the generated `~/Downloads/rax-cli/rax-<slug>-*.rax.enc.json` file in **Rax Console → Azure → 账号与订阅 → 接入账号 (Step 2)**.

### 2. Language & Local Preferences

```bash
# Override display language for a single invocation (zh / en / auto)
rax --lang en azure onboard
rax --lang zh doctor

# Show or persist CLI display language
rax lang
rax lang zh
rax lang en
rax lang auto

# Equivalent config subcommand
rax config lang zh
```

### 3. Redacted Diagnostic Logs

```bash
# Inspect recent local onboarding/diagnostic logs
rax logs

# Package redacted local diagnostic logs as a shareable JSON bundle
rax logs bundle --json
```

### 4. AI Agent Readiness (Claude Code / Codex / OpenCode)

```bash
# Machine-readable CLI schema, exit codes, and security boundary
rax agent-info

# Environment & Entra/Graph/ARM HTTPS connectivity preflight
rax doctor --json

# Line-flushed NDJSON event stream (step / device_code / done / error)
rax azure onboard --secret-days 365 --agent --apply
```

### 5. Validate a Sealed Bundle Envelope

```bash
rax azure verify --bundle ~/Downloads/rax-cli/rax-hailiang01-*.rax.enc.json --json
```
