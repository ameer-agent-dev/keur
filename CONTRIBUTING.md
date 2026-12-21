# Contributing to keur

Thanks for helping keep self-hosted n8n handoffs clean.

## Local Setup

Requires Node.js >= 20.0.0.

```bash
npm ci
npm run typecheck
npm run build
npm test
```

## Development Workflow

We follow test-driven development for every rule, loader, reporter, and receipt change:

1. Write a focused test in `test/` that fails against the current code.
2. Implement the minimal change in `src/` to make the test pass.
3. Run the full verification suite:
   ```bash
   npm run typecheck && npm run build && npm test
   ```

## Pull Request Checklist

- All tests pass with zero skipped tests and zero warnings.
- New or modified audit rules include both failing and passing test cases.
- Secret redaction tests confirm raw secret values never appear in stdout, JSON, Markdown, SARIF, or receipts.
- Relative TypeScript imports use explicit `.js` extensions (`NodeNext` ESM).
- Keep dependencies minimal; justify any new runtime package in the PR description.
