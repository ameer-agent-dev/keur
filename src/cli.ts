#!/usr/bin/env node
import { Command, CommanderError } from 'commander';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { loadCompose } from './loaders/compose.js';
import { loadEnvFile } from './loaders/env.js';
import { loadIgnoreFile } from './loaders/ignore.js';
import { loadRegistry } from './loaders/registry.js';
import { InputLoadError, loadWorkflows } from './loaders/workflows.js';
import { generateKeypair, KeygenError } from './receipt/keygen.js';
import { createReceipt } from './receipt/sign.js';
import { verifyReceipt } from './receipt/verify.js';
import { formatJson } from './reporters/json.js';
import { formatMarkdown } from './reporters/markdown.js';
import { formatSarif } from './reporters/sarif.js';
import { formatTable } from './reporters/table.js';
import { hasFailingFindings, runAudit } from './rules/index.js';
import type { AuditMode, AuditReport, KeurReceipt, OutputFormat } from './types.js';

const TOOL_VERSION = '0.1.0';
const DATE_REGEX = /^\d{4}-\d{2}-\d{2}$/;

const ReceiptSchema = z.object({
  receiptVersion: z.literal('1.0'),
  receiptId: z.string().min(1),
  issuedAtUtc: z.string().min(1),
  reportSha256: z.string().length(64),
  prevReceiptSha256: z.string().length(64).nullable(),
  publicKeyId: z.string().length(16),
  signatureEd25519: z.string().min(1),
});

const AuditReportSchema = z.object({
  tool: z.literal('keur'),
  version: z.string(),
  generatedAtUtc: z.string(),
  mode: z.enum(['single-tenant', 'agency']),
  summary: z.object({
    critical: z.number(),
    high: z.number(),
    medium: z.number(),
    info: z.number(),
    suppressed: z.number(),
  }),
  notices: z.array(z.string()),
  findings: z.array(z.record(z.unknown())),
});

function todayUtcDate(): string {
  return new Date().toISOString().slice(0, 10);
}

async function readJsonFile<T>(filePath: string, schema: z.ZodType<T>, label: string): Promise<T> {
  let raw: string;
  try {
    raw = await readFile(filePath, 'utf8');
  } catch (err) {
    throw new InputLoadError(`Unable to read ${label} (${filePath}): ${(err as Error).message}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new InputLoadError(`Malformed JSON in ${label} (${filePath}): ${(err as Error).message}`);
  }
  const result = schema.safeParse(parsed);
  if (!result.success) {
    throw new InputLoadError(
      `Invalid ${label} schema (${filePath}): ${result.error.issues.map((i) => i.message).join('; ')}`
    );
  }
  return result.data;
}

async function writeOutput(content: string, outPath?: string): Promise<void> {
  if (outPath) {
    await mkdir(path.dirname(path.resolve(outPath)), { recursive: true });
    await writeFile(outPath, content, 'utf8');
  } else {
    process.stdout.write(content);
  }
}

function renderReport(report: AuditReport, format: OutputFormat): string {
  switch (format) {
    case 'table':
      return formatTable(report);
    case 'json':
      return formatJson(report);
    case 'md':
      return formatMarkdown(report);
    case 'sarif':
      return formatSarif(report);
  }
}

export async function runCli(argv: string[]): Promise<number> {
  const program = new Command();
  let exitCode = 0;

  program
    .name('keur')
    .description('Offline audit check for self-hosted n8n exports and Docker configs, with signed receipts.')
    .version(TOOL_VERSION)
    .exitOverride()
    .configureOutput({
      writeOut: (str) => process.stdout.write(str),
      writeErr: (str) => process.stderr.write(str),
    });

  program
    .command('audit')
    .description('Audit n8n workflow exports, Docker Compose, and environment configs')
    .requiredOption('--workflows <dir>', 'Directory containing exported n8n workflow JSON files')
    .option('--compose <file>', 'Path to docker-compose.yml')
    .option('--env <file>', 'Path to .env file')
    .option('--ram-mb <num>', 'Available host RAM in MB')
    .option('--mode <mode>', 'Audit mode: single-tenant or agency', 'single-tenant')
    .option('--registry <file>', 'Custom models-eol.json registry path')
    .option('--ignore <file>', 'Path to .keurignore JSON file')
    .option('--as-of <date>', 'Reference date (YYYY-MM-DD) for EOL and ignore expiry')
    .option('--format <format>', 'Output format: table, json, md, or sarif', 'table')
    .option('--out <file>', 'Write output to file instead of stdout')
    .action(async (opts: Record<string, string | undefined>) => {
      const mode = opts.mode as AuditMode;
      if (mode !== 'single-tenant' && mode !== 'agency') {
        throw new InputLoadError(`Invalid --mode "${opts.mode}". Expected single-tenant or agency.`);
      }

      const format = opts.format as OutputFormat;
      if (!['table', 'json', 'md', 'sarif'].includes(format)) {
        throw new InputLoadError(`Invalid --format "${opts.format}". Expected table, json, md, or sarif.`);
      }

      let ramMb: number | undefined;
      if (opts.ramMb !== undefined) {
        ramMb = Number(opts.ramMb);
        if (!Number.isFinite(ramMb) || ramMb <= 0) {
          throw new InputLoadError(`Invalid --ram-mb "${opts.ramMb}". Expected a positive number.`);
        }
      }

      const asOfDate = opts.asOf ?? todayUtcDate();
      if (!DATE_REGEX.test(asOfDate)) {
        throw new InputLoadError(`Invalid --as-of "${asOfDate}". Expected YYYY-MM-DD.`);
      }

      const workflows = await loadWorkflows(opts.workflows!);
      const compose = opts.compose ? await loadCompose(opts.compose) : undefined;
      const env = opts.env ? await loadEnvFile(opts.env) : undefined;
      const registry = await loadRegistry(opts.registry);
      const ignore = opts.ignore ? await loadIgnoreFile(opts.ignore) : undefined;

      const report = runAudit({
        workflows,
        compose,
        env,
        ramMb,
        mode,
        registry,
        ignore,
        asOfDate,
        version: TOOL_VERSION,
      });

      const rendered = renderReport(report, format);
      await writeOutput(rendered, opts.out);
      exitCode = hasFailingFindings(report) ? 1 : 0;
    });

  program
    .command('keygen')
    .description('Generate an Ed25519 signing keypair for audit receipts')
    .requiredOption('--out <dir>', 'Output directory for keur.private.pem and keur.public.pem')
    .option('--force', 'Overwrite existing key files')
    .action(async (opts: { out: string; force?: boolean }) => {
      const result = await generateKeypair(opts.out, { force: Boolean(opts.force) });
      process.stdout.write(
        `Generated Ed25519 keypair (publicKeyId=${result.publicKeyId})\n` +
          `  Private key: ${result.privateKeyPath} (mode 0600)\n` +
          `  Public key:  ${result.publicKeyPath}\n`
      );
      exitCode = 0;
    });

  const receiptCmd = program
    .command('receipt')
    .description('Create and verify Ed25519-signed audit receipts');

  receiptCmd
    .command('create')
    .description('Sign an audit JSON report and optionally chain to a previous receipt')
    .requiredOption('--report <file>', 'Path to audit report JSON file')
    .requiredOption('--key <file>', 'Path to keur.private.pem')
    .option('--prev <file>', 'Optional path to previous receipt JSON for hash chaining')
    .requiredOption('--out <file>', 'Output path for signed receipt JSON')
    .action(async (opts: { report: string; key: string; prev?: string; out: string }) => {
      const report = (await readJsonFile(opts.report, AuditReportSchema, 'audit report')) as unknown as AuditReport;
      const prevReceipt = opts.prev
        ? await readJsonFile<KeurReceipt>(opts.prev, ReceiptSchema, 'previous receipt')
        : undefined;

      let privPem: string;
      try {
        privPem = await readFile(opts.key, 'utf8');
      } catch (err) {
        throw new InputLoadError(`Unable to read private key (${opts.key}): ${(err as Error).message}`);
      }

      let receipt: KeurReceipt;
      try {
        receipt = createReceipt(report, privPem, prevReceipt);
      } catch (err) {
        throw new InputLoadError(`Failed to sign receipt: ${(err as Error).message}`);
      }

      await writeOutput(JSON.stringify(receipt, null, 2) + '\n', opts.out);
      exitCode = 0;
    });

  receiptCmd
    .command('verify')
    .description('Verify an audit receipt signature, report hash, and optional chain link')
    .requiredOption('--receipt <file>', 'Path to signed receipt JSON file')
    .requiredOption('--report <file>', 'Path to audit report JSON file')
    .requiredOption('--pubkey <file>', 'Path to keur.public.pem')
    .option('--prev <file>', 'Optional path to previous receipt JSON to verify chain')
    .action(async (opts: { receipt: string; report: string; pubkey: string; prev?: string }) => {
      const receipt = await readJsonFile<KeurReceipt>(opts.receipt, ReceiptSchema, 'receipt');
      const report = (await readJsonFile(opts.report, AuditReportSchema, 'audit report')) as unknown as AuditReport;
      const prevReceipt = opts.prev
        ? await readJsonFile<KeurReceipt>(opts.prev, ReceiptSchema, 'previous receipt')
        : undefined;

      let pubPem: string;
      try {
        pubPem = await readFile(opts.pubkey, 'utf8');
      } catch (err) {
        throw new InputLoadError(`Unable to read public key (${opts.pubkey}): ${(err as Error).message}`);
      }

      let result;
      try {
        result = verifyReceipt(receipt, report, pubPem, prevReceipt);
      } catch (err) {
        throw new InputLoadError(`Invalid public key or verification input: ${(err as Error).message}`);
      }

      if (result.valid) {
        process.stdout.write(`VALID receiptId=${receipt.receiptId} publicKeyId=${receipt.publicKeyId}\n`);
        exitCode = 0;
      } else {
        process.stderr.write(`INVALID receiptId=${receipt.receiptId}\n`);
        for (const reason of result.reasons) {
          process.stderr.write(`  - ${reason}\n`);
        }
        exitCode = 1;
      }
    });

  try {
    await program.parseAsync(argv);
    return exitCode;
  } catch (err) {
    if (err instanceof CommanderError) {
      if (err.code === 'commander.helpDisplayed' || err.code === 'commander.version') {
        return 0;
      }
      return 2;
    }
    if (err instanceof InputLoadError || err instanceof KeygenError) {
      process.stderr.write(`Error: ${err.message}\n`);
      return 2;
    }
    process.stderr.write(`Unexpected error: ${(err as Error).message}\n`);
    return 2;
  }
}

const isMain =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]!) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  runCli(process.argv).then((code) => {
    process.exitCode = code;
  });
}
