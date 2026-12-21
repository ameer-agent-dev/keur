![keur](docs/banner.png)

# keur

Offline check for self-hosted n8n exports and Docker configs before client handoff, with signed audit receipts.

Self-hosted n8n builds break in the same handful of ways after handoff: queue mode left on SQLite, Redis evicting BullMQ keys under load, unauthenticated webhooks left open after testing, hardcoded bearer tokens committed inside workflow JSON, or retired model IDs failing weeks later. `keur` catches those offline before you hand over the server and lets you sign the audit report with an Ed25519 receipt chain.

## How it works

```mermaid
flowchart LR
  A["n8n Exports (JSON, Compose, .env)"] --> B["keur audit (12 offline rules + redaction)"]
  B --> C["Table / JSON / MD / SARIF"]
  B --> D["keur receipt create (Ed25519 + SHA-256 chain)"]
  D --> E["keur receipt verify (offline)"]
```

## Install

Requires Node.js >= 20.0.0.

```bash
git clone https://github.com/ameer-agent-dev/keur.git
cd keur
npm ci
npm run build
```

Run directly with Node or link globally:

```bash
node dist/cli.js --help
# or
npm link
keur --help
```

## Quick Start

Run an audit against exported n8n workflows, `docker-compose.yml`, and `.env`:

```bash
node dist/cli.js audit \
  --workflows fixtures/failing/workflows \
  --compose fixtures/failing/docker-compose.yml \
  --env fixtures/failing/.env.example \
  --ram-mb 4096 \
  --mode agency \
  --as-of 2026-12-22
```

Sample output:

```text
keur 0.1.0 | mode=agency | critical=5 high=4 medium=2 info=1 suppressed=0

SEVERITY    RULE                      TARGET                              MESSAGE
--------------------------------------------------------------------------------------------------------
CRITICAL    HARDCODED_SECRET          risky-agent.json#Direct API Call    Detected hardcoded Bearer token in risky-agent.json#Direct API Call (value redacted; sha256=...).
CRITICAL    INFRA_QUEUE_OOM           fixtures/failing/docker-compose.yml#EXECUTIONS_MODE  Queue mode OOM risk: host RAM 4096 MB is below the 8192 MB minimum for queue mode; N8N_CONCURRENCY_PRODUCTION_LIMIT is unset or invalid.
CRITICAL    INFRA_REDIS_EVICTION      fixtures/failing/docker-compose.yml#services.redis   Redis service "redis" in queue mode does not enforce "--maxmemory-policy noeviction".
CRITICAL    INFRA_SQLITE_QUEUE        fixtures/failing/docker-compose.yml#DB_TYPE          EXECUTIONS_MODE=queue is paired with unsupported DB_TYPE (sqlite).
CRITICAL    WEBHOOK_NO_AUTH           risky-agent.json#Public Hook        Webhook node "Public Hook" in "Risky Support Agent" has no authentication enabled.
```

### Exit Codes

- `0`: Zero unsuppressed `CRITICAL` or `HIGH` findings (or valid receipt on `receipt verify`).
- `1`: One or more unsuppressed `CRITICAL` or `HIGH` findings (or tampered/mismatched receipt).
- `2`: Invalid CLI flags, missing files, or malformed JSON/YAML inputs.

## Signed Audit Receipts

Generate a local Ed25519 keypair (private key written with mode `0600`), sign a JSON audit report, and chain subsequent audits with `--prev`:

```bash
node dist/cli.js keygen --out ./keys

node dist/cli.js audit \
  --workflows fixtures/clean/workflows \
  --compose fixtures/clean/docker-compose.yml \
  --env fixtures/clean/.env.example \
  --ram-mb 8192 \
  --format json \
  --out ./audit-1.json

node dist/cli.js receipt create \
  --report ./audit-1.json \
  --key ./keys/keur.private.pem \
  --out ./receipt-1.json

node dist/cli.js receipt verify \
  --receipt ./receipt-1.json \
  --report ./audit-1.json \
  --pubkey ./keys/keur.public.pem
```

To chain a second handoff audit to the first, pass `--prev ./receipt-1.json` to both `receipt create` and `receipt verify`. Any 1-byte change in the audit report, receipt signature, or previous receipt breaks verification with exit code `1`.

## Rules Checked

| Rule ID | Severity | Scope | What It Checks |
| --- | --- | --- | --- |
| `INFRA_QUEUE_OOM` | `CRITICAL` | host | Queue mode with `< 8192` MB RAM, missing concurrency limit, or `concurrency * 256 > ramMb` |
| `INFRA_REDIS_EVICTION` | `CRITICAL` | host | Queue mode Redis service without `--maxmemory-policy noeviction` |
| `INFRA_SQLITE_QUEUE` | `CRITICAL` | host | Queue mode paired with `DB_TYPE=sqlite` or unset `DB_TYPE` |
| `KEY_BACKUP_SPLIT` | `HIGH` | credential | Missing/weak/placeholder `N8N_ENCRYPTION_KEY`, or `/home/node/.n8n` mount without key separation |
| `INFRA_PRUNE_DISABLED` | `HIGH` | host | `EXECUTIONS_DATA_PRUNE=false` or unset without `EXECUTIONS_DATA_MAX_AGE` |
| `INFRA_BINARY_MEMORY` | `MEDIUM` | host | `N8N_DEFAULT_BINARY_DATA_MODE` unset or `default` instead of `filesystem` or `s3` |
| `MODEL_EOL` | `HIGH`/`MEDIUM` | model | Workflow nodes referencing retired (`HIGH`) or retiring-within-30-days (`MEDIUM`) model IDs |
| `NO_ERROR_WF` | `HIGH` | workflow | Active workflow without `settings.errorWorkflow` |
| `WEBHOOK_NO_AUTH` | `CRITICAL` | workflow | Webhook node with missing or `none` authentication |
| `HARDCODED_SECRET` | `CRITICAL` | credential | Literal secret patterns in workflows, `.env`, or Compose; emits SHA-256 hash only |
| `SUL_MULTI_CLIENT` | `INFO` | workflow | Advisory heuristic in `--mode agency` when `>= 2` client prefixes share one instance |
| `WORKFLOW_NO_TIMEOUT` | `MEDIUM` | workflow | Active workflow missing a positive `settings.executionTimeout` |

## Temporary Exceptions (`.keurignore`)

Pass `--ignore .keurignore` with a JSON file containing time-bounded entries:

```json
{
  "entries": [
    {
      "ruleId": "NO_ERROR_WF",
      "targetRef": "order-sync.json",
      "reason": "Staging workflow awaiting client pager setup",
      "expiresAt": "2027-01-31"
    }
  ]
}
```

Entries apply only when `expiresAt > --as-of`. Expired entries emit a notice and do not suppress findings.

## Scope and Limitations

- `keur` runs strictly offline against exported files. It does not connect to live n8n APIs, Docker daemons, or Redis instances.
- `HARDCODED_SECRET` uses regex pattern matching and never prints raw secret values in any output format. Treat it as a handoff guardrail, not a replacement for full secret scanning across git history.
- `SUL_MULTI_CLIENT` is an advisory heuristic only (`INFO`, never triggers exit `1`). Consult legal counsel for n8n Sustainable Use License interpretation.
- On Windows NTFS, Node's `0600` file mode does not map to POSIX permission bits; restrict private key ACLs using Windows filesystem permissions when generating keys on Windows.

## License

Licensed under the [Apache-2.0](LICENSE) license.
