// Invoke the real installed Next.js/TypeScript commands using the production
// scripts/config and a small route fixture. No type-checker or builder mocks.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { test } = require('node:test');

const web = path.resolve(__dirname, '../..');
const manifest = JSON.parse(fs.readFileSync(path.join(web, 'package.json'), 'utf8'));
const next = require.resolve('next/dist/bin/next');

function fixture(t, valid) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aisoc-route-gate-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.symlinkSync(path.join(web, 'node_modules'), path.join(dir, 'node_modules'), 'dir');
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'route-gate-fixture', private: true, dependencies: manifest.dependencies }));
  fs.copyFileSync(path.join(web, 'tsconfig.json'), path.join(dir, 'tsconfig.json'));
  fs.writeFileSync(path.join(dir, 'next-env.d.ts'), '/// <reference types="next" />\n');
  fs.writeFileSync(path.join(dir, 'next.config.js'), `
    const config = require(${JSON.stringify(path.join(web, 'next.config.js'))});
    module.exports = { ...config, turbopack: { root: __dirname }, experimental: { ...config.experimental, cpus: 1 } };
  `);
  const route = path.join(dir, 'src/app/api/probe/[id]');
  fs.mkdirSync(route, { recursive: true });
  const params = valid ? 'Promise<{ id: string }>' : '{ id: string }';
  fs.writeFileSync(path.join(route, 'route.ts'), `
    export async function GET(_request: Request, context: { params: ${params} }) {
      const params = await context.params;
      return Response.json({ id: params.id });
    }
  `);
  return dir;
}

function run(dir, command, args) {
  const result = spawnSync(command, args, {
    cwd: dir,
    env: {
      ...process.env,
      NEXT_TELEMETRY_DISABLED: '1',
      PATH: [path.dirname(process.execPath), path.join(web, 'node_modules/.bin'), path.join(web, '../../node_modules/.bin'), process.env.PATH].join(path.delimiter),
    },
    encoding: 'utf8',
    timeout: 120_000,
    maxBuffer: 2 * 1024 * 1024,
  });
  assert.ifError(result.error);
  return { status: result.status, output: result.stdout + result.stderr };
}

test('clean-checkout type-check rejects an invalid generated route contract', (t) => {
  const dir = fixture(t, false);
  assert.equal(fs.existsSync(path.join(dir, '.next')), false);
  const result = run(dir, 'sh', ['-c', manifest.scripts['type-check']]);
  assert.notEqual(result.status, 0, result.output);
  assert.match(result.output, /api\/probe\/\[id\]\/route/, result.output);
  assert.match(result.output, /RouteHandlerConfig/, result.output);
  assert.match(result.output, /params[\s\S]*Promise|Promise[\s\S]*params/, result.output);
});

test('the same type-check command accepts the supported async params contract', (t) => {
  const result = run(fixture(t, true), 'sh', ['-c', manifest.scripts['type-check']]);
  assert.equal(result.status, 0, result.output);
});

test('production builds reject invalid route types independently of a preceding CI job', (t) => {
  const result = run(fixture(t, false), process.execPath, [next, 'build', '--webpack']);
  assert.notEqual(result.status, 0, result.output);
  assert.match(result.output, /api\/probe\/\[id\]\/route/, result.output);
  assert.match(result.output, /invalid.*GET|RouteHandlerConfig/, result.output);
  assert.match(result.output, /params[\s\S]*Promise|Promise[\s\S]*params/, result.output);
});
