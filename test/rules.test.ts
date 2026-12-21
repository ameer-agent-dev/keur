import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { runAudit } from '../src/rules/index.js';
import { sha256Hex } from '../src/canonical-json.js';
import type {
  AuditInput,
  LoadedCompose,
  LoadedEnv,
  LoadedWorkflow,
  ModelEolRegistry,
} from '../src/types.js';

const BASE_REGISTRY: ModelEolRegistry = {
  lastUpdated: '2026-12-20',
  models: [
    {
      id: 'gpt-5-mini',
      provider: 'openai',
      eolDate: '2026-12-11',
      replacement: 'gpt-5.2-mini',
    },
    {
      id: 'gpt-4.1-preview',
      provider: 'openai',
      eolDate: '2027-01-10',
      replacement: 'gpt-5.2',
    },
  ],
};

function makeCleanWorkflow(overrides: Partial<LoadedWorkflow> = {}): LoadedWorkflow {
  const wf: LoadedWorkflow = {
    file: 'order-sync.json',
    name: 'Order Sync',
    active: true,
    settings: {
      errorWorkflow: 'wf-err',
      executionTimeout: 300,
    },
    nodes: [
      {
        id: '1',
        name: 'Order Webhook',
        type: 'n8n-nodes-base.webhook',
        parameters: {
          path: 'orders/sync',
          authentication: 'headerAuth',
        },
      },
      {
        id: '2',
        name: 'Current Model',
        type: '@n8n/n8n-nodes-langchain.lmChatOpenAi',
        parameters: {
          model: { __rl: true, value: 'gpt-5.2-mini', mode: 'list' },
        },
      },
    ],
    raw: {},
    ...overrides,
  };
  if (Object.keys(wf.raw).length === 0) {
    wf.raw = {
      name: wf.name,
      active: wf.active,
      settings: wf.settings,
      nodes: wf.nodes,
    };
  }
  return wf;
}

function makeCleanCompose(overrides: Partial<LoadedCompose> = {}): LoadedCompose {
  return {
    file: 'docker-compose.yml',
    services: [
      {
        name: 'n8n',
        image: 'n8nio/n8n:1.95.3',
        environment: {
          EXECUTIONS_MODE: 'queue',
          DB_TYPE: 'postgresdb',
          N8N_CONCURRENCY_PRODUCTION_LIMIT: '10',
          N8N_ENCRYPTION_KEY: '${N8N_ENCRYPTION_KEY}',
          KEUR_KEY_BACKUP_VERIFIED: 'true',
          EXECUTIONS_DATA_PRUNE: 'true',
          EXECUTIONS_DATA_MAX_AGE: '168',
          N8N_DEFAULT_BINARY_DATA_MODE: 'filesystem',
        },
        command: [],
        volumes: ['n8n_data:/home/node/.n8n'],
      },
      {
        name: 'redis',
        image: 'redis:7-alpine',
        environment: {},
        command: ['redis-server', '--maxmemory-policy', 'noeviction'],
        volumes: [],
      },
    ],
    ...overrides,
  };
}

function makeCleanEnv(values: Record<string, string> = {}): LoadedEnv {
  return {
    file: '.env',
    values: {
      EXECUTIONS_MODE: 'queue',
      DB_TYPE: 'postgresdb',
      N8N_CONCURRENCY_PRODUCTION_LIMIT: '10',
      N8N_ENCRYPTION_KEY: 'prod-key-9f3c7e2a8b1d4f60a2c5e8b1',
      KEUR_KEY_BACKUP_VERIFIED: 'true',
      EXECUTIONS_DATA_PRUNE: 'true',
      EXECUTIONS_DATA_MAX_AGE: '168',
      N8N_DEFAULT_BINARY_DATA_MODE: 'filesystem',
      ...values,
    },
  };
}

function baseInput(overrides: Partial<AuditInput> = {}): AuditInput {
  return {
    workflows: [makeCleanWorkflow()],
    compose: makeCleanCompose(),
    env: makeCleanEnv(),
    ramMb: 8192,
    mode: 'single-tenant',
    registry: BASE_REGISTRY,
    asOfDate: '2026-12-22',
    version: '0.1.0',
    generatedAtUtc: '2026-12-22T00:00:00.000Z',
    ...overrides,
  };
}

describe('keur audit rules (all 12 rules)', () => {
  it('passes cleanly on compliant infrastructure and workflows', () => {
    const report = runAudit(baseInput());
    assert.equal(report.findings.length, 0);
    assert.equal(report.summary.critical, 0);
    assert.equal(report.summary.high, 0);
    assert.equal(report.notices.length, 0);
  });

  it('Rule 1 INFRA_QUEUE_OOM: flags low RAM, unset concurrency, or concurrency*256 > ramMb', () => {
    const lowRam = runAudit(baseInput({ ramMb: 4096 }));
    assert.ok(lowRam.findings.some((f) => f.ruleId === 'INFRA_QUEUE_OOM' && f.severity === 'CRITICAL'));

    const composeNoConcurrency = makeCleanCompose();
    delete composeNoConcurrency.services[0]!.environment.N8N_CONCURRENCY_PRODUCTION_LIMIT;
    const envNoConcurrency = makeCleanEnv();
    delete envNoConcurrency.values.N8N_CONCURRENCY_PRODUCTION_LIMIT;
    const unsetConc = runAudit(baseInput({ compose: composeNoConcurrency, env: envNoConcurrency }));
    assert.ok(unsetConc.findings.some((f) => f.ruleId === 'INFRA_QUEUE_OOM' && f.severity === 'CRITICAL'));

    const highConcCompose = makeCleanCompose();
    highConcCompose.services[0]!.environment.N8N_CONCURRENCY_PRODUCTION_LIMIT = '40';
    const highConcEnv = makeCleanEnv({ N8N_CONCURRENCY_PRODUCTION_LIMIT: '40' });
    const overBudget = runAudit(baseInput({ compose: highConcCompose, env: highConcEnv, ramMb: 8192 }));
    assert.ok(overBudget.findings.some((f) => f.ruleId === 'INFRA_QUEUE_OOM' && f.severity === 'CRITICAL'));
  });

  it('Rule 2 INFRA_REDIS_EVICTION: flags redis missing noeviction in queue mode and passes with noeviction', () => {
    const badCompose = makeCleanCompose();
    badCompose.services[1]!.command = ['redis-server', '--maxmemory-policy', 'allkeys-lru'];
    const failing = runAudit(baseInput({ compose: badCompose }));
    assert.ok(failing.findings.some((f) => f.ruleId === 'INFRA_REDIS_EVICTION' && f.severity === 'CRITICAL'));

    const emptyCmdCompose = makeCleanCompose();
    emptyCmdCompose.services[1]!.command = [];
    const failingEmpty = runAudit(baseInput({ compose: emptyCmdCompose }));
    assert.ok(failingEmpty.findings.some((f) => f.ruleId === 'INFRA_REDIS_EVICTION' && f.severity === 'CRITICAL'));

    const passing = runAudit(baseInput());
    assert.ok(!passing.findings.some((f) => f.ruleId === 'INFRA_REDIS_EVICTION'));
  });

  it('Rule 3 INFRA_SQLITE_QUEUE: flags queue mode with sqlite or unset DB_TYPE', () => {
    const badCompose = makeCleanCompose();
    badCompose.services[0]!.environment.DB_TYPE = 'sqlite';
    const badEnv = makeCleanEnv({ DB_TYPE: 'sqlite' });
    const sqliteFail = runAudit(baseInput({ compose: badCompose, env: badEnv }));
    assert.ok(sqliteFail.findings.some((f) => f.ruleId === 'INFRA_SQLITE_QUEUE' && f.severity === 'CRITICAL'));

    const unsetCompose = makeCleanCompose();
    delete unsetCompose.services[0]!.environment.DB_TYPE;
    const unsetEnv = makeCleanEnv();
    delete unsetEnv.values.DB_TYPE;
    const unsetFail = runAudit(baseInput({ compose: unsetCompose, env: unsetEnv }));
    assert.ok(unsetFail.findings.some((f) => f.ruleId === 'INFRA_SQLITE_QUEUE' && f.severity === 'CRITICAL'));
  });

  it('Rule 4 KEY_BACKUP_SPLIT: flags missing/short/placeholder encryption key and unverified mount without separate key ref', () => {
    const placeholderEnv = makeCleanEnv({ N8N_ENCRYPTION_KEY: 'changeme' });
    const failPlaceholder = runAudit(baseInput({ env: placeholderEnv }));
    assert.ok(failPlaceholder.findings.some((f) => f.ruleId === 'KEY_BACKUP_SPLIT' && f.severity === 'HIGH'));

    const shortEnv = makeCleanEnv({ N8N_ENCRYPTION_KEY: 'too-short' });
    const failShort = runAudit(baseInput({ env: shortEnv }));
    assert.ok(failShort.findings.some((f) => f.ruleId === 'KEY_BACKUP_SPLIT' && f.severity === 'HIGH'));

    const mountCompose = makeCleanCompose();
    delete mountCompose.services[0]!.environment.KEUR_KEY_BACKUP_VERIFIED;
    delete mountCompose.services[0]!.environment.N8N_ENCRYPTION_KEY;
    const failMount = runAudit(baseInput({ compose: mountCompose, env: undefined }));
    assert.ok(failMount.findings.some((f) => f.ruleId === 'KEY_BACKUP_SPLIT' && f.severity === 'HIGH'));

    // Separate valid key env ref without KEUR_KEY_BACKUP_VERIFIED passes per approved resolution
    const separateRefCompose = makeCleanCompose();
    delete separateRefCompose.services[0]!.environment.KEUR_KEY_BACKUP_VERIFIED;
    const separateRefEnv = makeCleanEnv();
    delete separateRefEnv.values.KEUR_KEY_BACKUP_VERIFIED;
    const passSeparate = runAudit(baseInput({ compose: separateRefCompose, env: separateRefEnv }));
    assert.ok(!passSeparate.findings.some((f) => f.ruleId === 'KEY_BACKUP_SPLIT'));
  });

  it('Rule 5 INFRA_PRUNE_DISABLED: flags prune disabled or unset without max age', () => {
    const composeOff = makeCleanCompose();
    composeOff.services[0]!.environment.EXECUTIONS_DATA_PRUNE = 'false';
    const envOff = makeCleanEnv({ EXECUTIONS_DATA_PRUNE: 'false' });
    const failOff = runAudit(baseInput({ compose: composeOff, env: envOff }));
    assert.ok(failOff.findings.some((f) => f.ruleId === 'INFRA_PRUNE_DISABLED' && f.severity === 'HIGH'));

    const composeUnset = makeCleanCompose();
    delete composeUnset.services[0]!.environment.EXECUTIONS_DATA_PRUNE;
    delete composeUnset.services[0]!.environment.EXECUTIONS_DATA_MAX_AGE;
    const envUnset = makeCleanEnv();
    delete envUnset.values.EXECUTIONS_DATA_PRUNE;
    delete envUnset.values.EXECUTIONS_DATA_MAX_AGE;
    const failUnset = runAudit(baseInput({ compose: composeUnset, env: envUnset }));
    assert.ok(failUnset.findings.some((f) => f.ruleId === 'INFRA_PRUNE_DISABLED' && f.severity === 'HIGH'));
  });

  it('Rule 6 INFRA_BINARY_MEMORY: flags unset or default binary mode when compose/env supplied', () => {
    const composeDefault = makeCleanCompose();
    composeDefault.services[0]!.environment.N8N_DEFAULT_BINARY_DATA_MODE = 'default';
    const envDefault = makeCleanEnv({ N8N_DEFAULT_BINARY_DATA_MODE: 'default' });
    const failDefault = runAudit(baseInput({ compose: composeDefault, env: envDefault }));
    assert.ok(failDefault.findings.some((f) => f.ruleId === 'INFRA_BINARY_MEMORY' && f.severity === 'MEDIUM'));

    const composeS3 = makeCleanCompose();
    composeS3.services[0]!.environment.N8N_DEFAULT_BINARY_DATA_MODE = 's3';
    const envS3 = makeCleanEnv({ N8N_DEFAULT_BINARY_DATA_MODE: 's3' });
    const passS3 = runAudit(baseInput({ compose: composeS3, env: envS3 }));
    assert.ok(!passS3.findings.some((f) => f.ruleId === 'INFRA_BINARY_MEMORY'));
  });

  it('Rule 7 MODEL_EOL: flags expired (HIGH), retiring within 30d (MEDIUM), and stale registry notice', () => {
    const expiredWf = makeCleanWorkflow({
      nodes: [
        {
          id: '1',
          name: 'Legacy Chat',
          type: '@n8n/n8n-nodes-langchain.lmChatOpenAi',
          parameters: { model: { __rl: true, value: 'gpt-5-mini', mode: 'list' } },
        },
      ],
    });
    const highReport = runAudit(baseInput({ workflows: [expiredWf] }));
    assert.ok(highReport.findings.some((f) => f.ruleId === 'MODEL_EOL' && f.severity === 'HIGH'));

    const upcomingWf = makeCleanWorkflow({
      nodes: [
        {
          id: '1',
          name: 'Preview Chat',
          type: '@n8n/n8n-nodes-langchain.lmChatOpenAi',
          parameters: { modelId: 'gpt-4.1-preview' },
        },
      ],
    });
    const medReport = runAudit(baseInput({ workflows: [upcomingWf] }));
    assert.ok(medReport.findings.some((f) => f.ruleId === 'MODEL_EOL' && f.severity === 'MEDIUM'));

    const staleReport = runAudit(baseInput({ asOfDate: '2027-02-15' }));
    assert.ok(staleReport.notices.some((n) => n.toLowerCase().includes('models-eol') || n.toLowerCase().includes('stale')));
  });

  it('Rule 8 NO_ERROR_WF: flags active workflow without errorWorkflow and ignores inactive', () => {
    const activeNoErr = makeCleanWorkflow({ settings: { executionTimeout: 120 } });
    const fail = runAudit(baseInput({ workflows: [activeNoErr] }));
    assert.ok(fail.findings.some((f) => f.ruleId === 'NO_ERROR_WF' && f.severity === 'HIGH'));

    const inactiveNoErr = makeCleanWorkflow({ active: false, settings: { executionTimeout: 120 } });
    const pass = runAudit(baseInput({ workflows: [inactiveNoErr] }));
    assert.ok(!pass.findings.some((f) => f.ruleId === 'NO_ERROR_WF'));
  });

  it('Rule 9 WEBHOOK_NO_AUTH: flags missing or none authentication on webhook nodes', () => {
    const noAuthWf = makeCleanWorkflow({
      nodes: [
        { id: '1', name: 'Open Hook', type: 'n8n-nodes-base.webhook', parameters: { path: 'open' } },
      ],
    });
    const failMissing = runAudit(baseInput({ workflows: [noAuthWf] }));
    assert.ok(failMissing.findings.some((f) => f.ruleId === 'WEBHOOK_NO_AUTH' && f.severity === 'CRITICAL'));

    const noneAuthWf = makeCleanWorkflow({
      nodes: [
        {
          id: '1',
          name: 'None Hook',
          type: 'n8n-nodes-base.webhook',
          parameters: { path: 'open', authentication: 'none' },
        },
      ],
    });
    const failNone = runAudit(baseInput({ workflows: [noneAuthWf] }));
    assert.ok(failNone.findings.some((f) => f.ruleId === 'WEBHOOK_NO_AUTH' && f.severity === 'CRITICAL'));
  });

  it('Rule 10 HARDCODED_SECRET: detects secrets in workflow and env without leaking raw secret', () => {
    const secret = 'ghp_1234567890abcdefghij123456';
    const secretWf = makeCleanWorkflow({
      nodes: [
        {
          id: '1',
          name: 'GitHub Call',
          type: 'n8n-nodes-base.httpRequest',
          parameters: { token: secret },
        },
      ],
    });
    const report = runAudit(baseInput({ workflows: [secretWf] }));
    const finding = report.findings.find((f) => f.ruleId === 'HARDCODED_SECRET');
    assert.ok(finding);
    assert.equal(finding.severity, 'CRITICAL');
    assert.equal(finding.evidenceHash, sha256Hex(secret));
    assert.ok(!JSON.stringify(finding).includes(secret));
  });

  it('Rule 11 SUL_MULTI_CLIENT: emits INFO ADVISORY_HEURISTIC only in agency mode with >=2 clients', () => {
    const clientA = makeCleanWorkflow({
      file: 'client-a.json',
      name: 'Client A',
      nodes: [
        {
          id: '1',
          name: 'Hook A',
          type: 'n8n-nodes-base.webhook',
          parameters: { path: '/client-a/events', authentication: 'headerAuth' },
          credentials: { httpHeaderAuth: { id: 'a', name: 'clientA_api' } },
        },
      ],
    });
    const clientB = makeCleanWorkflow({
      file: 'client-b.json',
      name: 'Client B',
      nodes: [
        {
          id: '1',
          name: 'Hook B',
          type: 'n8n-nodes-base.webhook',
          parameters: { path: '/client-b/events', authentication: 'headerAuth' },
          credentials: { httpHeaderAuth: { id: 'b', name: 'clientB_api' } },
        },
      ],
    });

    const singleTenant = runAudit(baseInput({ workflows: [clientA, clientB], mode: 'single-tenant' }));
    assert.ok(!singleTenant.findings.some((f) => f.ruleId === 'SUL_MULTI_CLIENT'));

    const agency = runAudit(baseInput({ workflows: [clientA, clientB], mode: 'agency' }));
    const sul = agency.findings.find((f) => f.ruleId === 'SUL_MULTI_CLIENT');
    assert.ok(sul);
    assert.equal(sul.severity, 'INFO');
    assert.equal(sul.category, 'ADVISORY_HEURISTIC');
    assert.equal(agency.summary.critical, 0);
    assert.equal(agency.summary.high, 0);
  });

  it('Rule 12 WORKFLOW_NO_TIMEOUT: flags active workflow missing or <=0 executionTimeout', () => {
    const missingTimeout = makeCleanWorkflow({ settings: { errorWorkflow: 'wf-err' } });
    const failMissing = runAudit(baseInput({ workflows: [missingTimeout] }));
    assert.ok(failMissing.findings.some((f) => f.ruleId === 'WORKFLOW_NO_TIMEOUT' && f.severity === 'MEDIUM'));

    const zeroTimeout = makeCleanWorkflow({ settings: { errorWorkflow: 'wf-err', executionTimeout: 0 } });
    const failZero = runAudit(baseInput({ workflows: [zeroTimeout] }));
    assert.ok(failZero.findings.some((f) => f.ruleId === 'WORKFLOW_NO_TIMEOUT' && f.severity === 'MEDIUM'));
  });

  it('honors active .keurignore entries and emits a notice for expired entries without suppressing', () => {
    const noErrWf = makeCleanWorkflow({ settings: { executionTimeout: 120 } });
    const activeIgnore = runAudit(
      baseInput({
        workflows: [noErrWf],
        ignore: {
          entries: [
            {
              ruleId: 'NO_ERROR_WF',
              targetRef: 'order-sync.json',
              reason: 'Temporary staging exception',
              expiresAt: '2027-01-15',
            },
          ],
        },
      })
    );
    assert.equal(activeIgnore.summary.high, 0);
    assert.equal(activeIgnore.summary.suppressed, 1);
    assert.equal(activeIgnore.findings.find((f) => f.ruleId === 'NO_ERROR_WF')?.suppressed, true);

    const expiredIgnore = runAudit(
      baseInput({
        workflows: [noErrWf],
        ignore: {
          entries: [
            {
              ruleId: 'NO_ERROR_WF',
              targetRef: 'order-sync.json',
              reason: 'Old staging exception',
              expiresAt: '2026-12-01',
            },
          ],
        },
      })
    );
    assert.equal(expiredIgnore.summary.high, 1);
    assert.equal(expiredIgnore.summary.suppressed, 0);
    assert.ok(expiredIgnore.notices.some((n) => n.includes('NO_ERROR_WF') && n.includes('expired')));
  });
});
