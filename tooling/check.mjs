import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const cwd = fileURLToPath(new URL('..', import.meta.url));
const suites = ['module', 'security', 'account-flow', 'interface', 'boundaries'];
const selected = process.argv.slice(2);
const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.toUpperCase().startsWith('AUTH_')));

async function run(args, environment = env) {
  const child = spawn(process.execPath, [...process.execArgv, ...args], { cwd, env: environment, stdio: 'inherit' });
  const [code, signal] = await once(child, 'exit');
  if (code !== 0) throw new Error(`${args.at(-1)} exited with ${signal ?? code}.`);
}

async function runWithService(suite) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'auth-verification-'));
  const db = path.join(dir, 'auth.db');
  try {
    const child = spawn(process.execPath, [...process.execArgv, '--input-type=module', '--eval', `
      import { config } from './config.mjs';
      config.port = 0;
      await import('./server.mjs');
    `], { cwd, env: { ...env, AUTH_DB: db }, stdio: ['ignore', 'pipe', 'inherit'] });
    const closed = once(child, 'close');
    const lines = readline.createInterface({ input: child.stdout });
    try {
      const url = await new Promise((resolve, reject) => {
        lines.on('line', line => {
          const match = /^Authentication service listening at (http:\/\/127\.0\.0\.1:\d+)$/.exec(line);
          if (match) resolve(match[1]);
        });
        closed.then(([code, signal]) => reject(new Error(`Authentication service exited with ${signal ?? code}.`)), reject);
      });
      await run([`tooling/${suite}.mjs`], { ...env, AUTH_VERIFICATION_URL: url, AUTH_VERIFICATION_DB: db });
    } finally {
      lines.close();
      child.kill();
      await closed;
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

try {
  for (const suite of selected.length ? selected : suites) {
    if (suite === 'module') await run(['--test', 'tooling/module.mjs']);
    else if (suites.includes(suite) || suite === 'capture') await runWithService(suite);
    else throw new Error(`Unknown verification suite: ${suite}. Choose ${[...suites, 'capture'].join(', ')}.`);
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
