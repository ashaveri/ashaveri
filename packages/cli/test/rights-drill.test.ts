import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { noteSpawn, spawnCeilingForCalls } from './support/spawn-budget.js';

/**
 * The rights exercise, run the way an operator runs it.
 *
 * This suite starts the drill as a child and reads what it printed and what it filed. It imports nothing
 * from `scripts/`, because a check that reached into the drill's own functions would pass on a host where
 * the drill cannot run, and what is being proved is that one command builds a store, serves from it,
 * erases it, restores it, and reports honestly about all of that.
 *
 * The verdicts are pinned here as well as in the drill. A leg whose mechanism ships and a leg whose
 * mechanism is missing are different claims, and the day one of them changes, two files have to move:
 * a row that stopped being exercised goes red rather than disappearing from the table.
 */

const DRILL = fileURLToPath(new URL('../scripts/rights-drill/drill.ts', import.meta.url));
const SCRIPTS = fileURLToPath(new URL('../scripts/rights-drill/', import.meta.url));
const CHECKOUT = fileURLToPath(new URL('../../../', import.meta.url));

/** One child that boots a gateway, runs erasures as children of its own, and opens stores to restore. */
const SPAWN_DEADLINE_MS = 60_000;
const CEILING = spawnCeilingForCalls(1, SPAWN_DEADLINE_MS);

const tempDir = mkdtempSync(join(tmpdir(), 'ashaveri-rights-drill-case-'));

afterAll(() => {
  rmSync(tempDir, { recursive: true, force: true });
});

interface Check {
  name: string;
  expect: string;
  observed: string;
  passed: boolean;
}

interface Leg {
  leg: number;
  name: string;
  summary: string;
  built: boolean;
  verdict: string;
  checks: Check[];
  commands: string[];
  notes: string[];
  missing: string[];
  readings?: {
    before: { observedFiles: string[]; syntaxInvalid: number; schemaInvalid: number; schemaInvalidMatches: number; credentialMatches: number };
    after: { observedFiles: string[]; syntaxInvalid: number; schemaInvalid: number; schemaInvalidMatches: number; credentialMatches: number };
  };
}

interface DrillRecord {
  counts: { legs: number; exercised: number; not_built: number; failed: number; checks: number; checks_failed: number };
  store: string;
  legs: Leg[];
  missing: string[];
  warnings: { code: string; message: string }[];
}

interface DrillRun {
  status: number | null;
  stdout: string;
  stderr: string;
  recordPath: string;
  record: DrillRecord;
}

function runDrill(name: string, extra: readonly string[] = []): DrillRun {
  const recordPath = join(tempDir, `${name}-record.json`);
  noteSpawn(SPAWN_DEADLINE_MS);
  const result = spawnSync(process.execPath, [DRILL, '--record', recordPath, ...extra], {
    encoding: 'utf8',
    timeout: SPAWN_DEADLINE_MS,
    killSignal: 'SIGKILL',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  expect(result.error, `the drill did not start: ${String(result.error)}`).toBeUndefined();
  expect(existsSync(recordPath), `the drill did not file the record it names: ${recordPath}`).toBe(true);
  const record = JSON.parse(readFileSync(recordPath, 'utf8')) as DrillRecord;
  const warnings = result.stderr.split('\n').filter((line) => line.length > 0 && !line.startsWith('(Use `node --trace-warnings'));
  expect(record.warnings).toHaveLength(warnings.length);
  for (const [index, line] of warnings.entries()) {
    expect(line).toMatch(/^\(node:\d+\) \[ASHAVERI_ACCESS_JOURNAL_DRAIN_STALLED\] Warning: /u);
    expect(record.warnings[index]?.code).toBe('ASHAVERI_ACCESS_JOURNAL_DRAIN_STALLED');
    expect(line).toContain(record.warnings[index]?.message);
  }
  return {
    status: result.status,
    stdout: result.stdout,
    stderr: result.stderr,
    recordPath,
    record,
  };
}

function runInjectedDrill(name: string, leg: number, source: string): DrillRun {
  const preload = join(tempDir, `${name}.mjs`);
  const recordPath = join(tempDir, `${name}-record.json`);
  writeFileSync(preload, source);
  noteSpawn(15_000);
  const result = spawnSync(process.execPath, ['--import', pathToFileURL(preload).href, DRILL, '--record', recordPath, '--only', `${String(leg)},6`], {
    encoding: 'utf8', timeout: 15_000, killSignal: 'SIGKILL', stdio: ['ignore', 'pipe', 'pipe'],
  });
  expect(result.error, `the failed drill must terminate: ${String(result.error)}\n${result.stdout}`).toBeUndefined();
  expect(existsSync(recordPath), result.stdout).toBe(true);
  return { status: result.status, stdout: result.stdout, stderr: result.stderr, recordPath, record: JSON.parse(readFileSync(recordPath, 'utf8')) as DrillRecord };
}

/**
 * A preload that refuses only the drill's own store root, so every directory a leg builds inside it is still
 * removed for real and nothing stands between the run and a clean verdict but the volume it drew itself.
 * `refuses` is how many asks the child turns down: `null` refuses every one of them, which is the stranding,
 * and `1` lets the second ask through, which is the recovery the command's wait exists for.
 */
function stuckStorePreload(refuses: number | null): string {
  return `
    import fs from 'node:fs';
    import { syncBuiltinESMExports } from 'node:module';
    const real = fs.rmSync;
    const drawn = /[\\\\/]ashaveri-rights-drill-[0-9A-Za-z]{6}$/;
    let refused = ${refuses === null ? 'Infinity' : String(refuses)};
    fs.rmSync = (path, ...rest) => {
      if (refused > 0 && drawn.test(String(path))) {
        if (Number.isFinite(refused)) refused -= 1;
        throw Object.assign(new Error('resource busy or locked, rmSync'), { code: 'EBUSY' });
      }
      return real(path, ...rest);
    };
    syncBuiltinESMExports();
  `;
}

/**
 * Asks a stranded store back the way the command under test does. The suite runs in the same process as the
 * child's parent, so a handle this host has not finished closing is a condition of the host rather than a
 * defect of the case, and a cleanup that refuses to wait once would be less tolerant than the run it inspects.
 */
function giveStoreBack(dir: string): void {
  const pause = new Int32Array(new SharedArrayBuffer(4));
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    rmSync(dir, { recursive: true, force: true });
    if (!existsSync(dir)) return;
    Atomics.wait(pause, 0, 0, 150);
  }
}

/** The table's rows: one per leg, each carrying a verdict and a check count. */
function tableRows(stdout: string): string[] {
  return stdout.split('\n').filter((line) => /^ {0,2}\d {2}\S/u.test(line));
}

function named(leg: Leg, name: string): Check | undefined {
  return leg.checks.find((one) => one.name === name);
}

describe('the rights exercise drill', () => {
  it('runs every leg against a temporary store and reports each one', { timeout: CEILING }, () => {
    const scripts = readdirSync(SCRIPTS).sort();
    const { status, stdout, record, recordPath } = runDrill('full');
    expect(status, `the drill exited ${String(status)}:\n${stdout}`).toBe(0);

    expect(stdout).toContain('rights exercise drill, synthetic identities only');
    expect(stdout).toContain(`record: ${recordPath}`);
    // The store the run built is the operating system's temporary directory, never this tree, and the
    // sources next to this suite are the files the drill was written from and nothing more.
    expect(record.store).toContain('ashaveri-rights-drill-');
    // The second of the record's three store states: the run asked for the volume back and got it, so the
    // member says so beside the path. A run that could not remove it files a different clause, and a run
    // told to keep it files the bare path, and each of those is read by its own case below.
    expect(record.store.endsWith(' (removed at the end of the run)'), JSON.stringify(record.store)).toBe(true);
    expect(existsSync(record.store.slice(0, -' (removed at the end of the run)'.length)), `the record names a store the run left: ${record.store}`).toBe(false);
    expect(readdirSync(SCRIPTS).sort()).toEqual(scripts);

    const rows = tableRows(stdout);
    expect(rows).toHaveLength(6);
    expect(rows.map((row) => (row.trim().split(/\s+/u))[0])).toEqual(['1', '2', '3', '4', '5', '6']);
    for (const row of rows) {
      expect(row).toMatch(/EXERCISED|NOT BUILT|NOT EXERCISED/u);
      expect(row).toMatch(/\d+\/\d+/u);
    }

    expect(record.legs).toHaveLength(6);
    expect(record.counts.failed).toBe(0);
    expect(record.counts.checks_failed).toBe(0);
    expect(record.counts.checks).toBe(record.legs.reduce((sum, leg) => sum + leg.checks.length, 0));

    expect(record.legs.map((leg) => [leg.leg, leg.name, leg.verdict])).toEqual([
      [1, 'authorized subject access', 'NOT BUILT'],
      [2, 'quiesced erasure', 'EXERCISED'],
      [3, 'coordinated erasure', 'NOT BUILT'],
      [4, 'hold conflicts', 'EXERCISED'],
      [5, 'backup restoration', 'EXERCISED'],
      [6, 'processor notification', 'NOT BUILT'],
    ]);

    for (const leg of record.legs) {
      expect(leg.checks.length, `leg ${String(leg.leg)} reported no checks to exercise`).toBeGreaterThanOrEqual(3);
      expect(leg.commands.length, `leg ${String(leg.leg)} recorded no command`).toBeGreaterThan(0);
      for (const each of leg.checks) {
        expect(each.passed, `${leg.name}: ${each.name} expected ${each.expect} and saw ${each.observed}`).toBe(true);
      }
      if (leg.verdict === 'NOT BUILT') {
        // A row claiming an absence has to have asked the shipped code about it, so the observation the
        // check rests on carries an answer rather than the expectation repeated back.
        expect(leg.missing.length, `a NOT BUILT row must name what is missing (leg ${String(leg.leg)})`).toBeGreaterThan(0);
        expect(leg.checks.every((each) => each.observed.length > 0)).toBe(true);
      } else {
        expect(leg.missing, `an exercised row must not claim past a gap it exercised (leg ${String(leg.leg)})`).toEqual([]);
      }
    }
  });

  it('reports the erasure arithmetic and the hold refusal a reviewer can check', { timeout: CEILING }, () => {
    const { record } = runDrill('arithmetic');
    const [, quiesced, coordinated, hold] = record.legs as [Leg, Leg, Leg, Leg];

    const removed = named(quiesced, 'records the run says it removed');
    expect(removed?.observed).toBe(removed?.expect);
    expect(Number(removed?.observed)).toBeGreaterThan(0);
    expect(named(quiesced, 'credential matches left in observed files')?.observed).toBe('0');
    // The count the door reports is shown against the bytes the volume holds, part by part, in both
    // directions: what it read before, and what it can be proved to have left behind.
    expect(quiesced.checks.filter((one) => one.name.endsWith('before, from the disk'))).toHaveLength(2);
    expect(quiesced.checks.filter((one) => one.name.endsWith('after, on the disk'))).toHaveLength(2);
    expect(named(quiesced, 'a second run over the same volume')?.observed).toContain('removed 0');

    expect(named(coordinated, 'the served path was live across the erasure')?.passed).toBe(true);
    expect(named(coordinated, 'credential matches left in observed files')?.observed).toBe('0');
    expect(named(coordinated, 'records the run says it removed')?.observed).toBe('16');
    const bound = named(coordinated, 'distinct peer request ids in observed files');
    expect(bound?.passed).toBe(true);
    expect(String(bound?.observed)).toMatch(/^\d+ ids for 28 answers$/u);
    expect(coordinated.notes.some((one) => one.includes('reconciliation'))).toBe(true);
    expect(named(coordinated, 'no request was shed by the erasure')?.observed).toContain('0 not 200');

    expect(named(hold, 'the refusal names the code and its sentence')?.expect).toContain('HOLD_ERASURE_REFUSED');
    expect(named(hold, 'bytes of the seeded access-log directory')?.observed).toBe('unchanged');
    expect(named(hold, 'a marker filed by the refused run')?.observed).toBe('none');
    expect(named(hold, 'the count the store reports as held')?.observed).toBe('5');
    expect(named(hold, 'records a 100s window cannot reach, kept by the hold')?.observed).toBe('6');
  });

  it('separates malformed JSON from foreign credential matches in the filed readings', { timeout: CEILING }, () => {
    const { status, stdout, record } = runDrill('classified', ['--only', '2']);
    const leg = record.legs[0];
    expect(leg?.readings?.before).toMatchObject({
      syntaxInvalid: 6, schemaInvalid: 4, schemaInvalidMatches: 3, credentialMatches: 354,
      observedFiles: [
        'access-2026-03-01-000.jsonl', 'access-2026-03-01-001.jsonl', 'access-2026-03-01-002.jsonl',
        'journal-000.jsonl', 'journal-001.jsonl', 'journal-002.jsonl',
      ],
    });
    expect(leg?.readings?.after).toMatchObject({
      syntaxInvalid: 6, schemaInvalid: 1, schemaInvalidMatches: 0, credentialMatches: 0,
      observedFiles: ['access-2026-03-01-000.jsonl', 'access-2026-03-01-001.jsonl', 'journal-000.jsonl', 'journal-002.jsonl'],
    });
    expect(leg && named(leg, 'records the run says it removed')?.observed).toBe('354');
    expect(status, stdout).toBe(0);
  });

  it('retains exact foreign bytes and receipts journal rewrites and deletions', { timeout: CEILING }, () => {
    const { status, stdout, record } = runDrill('retained', ['--only', '2', '--keep']);
    try {
      // The first of the record's three store states: an operator who asked to keep the volume is told so by
      // the bare path, with no clause about a removal this run was told not to attempt.
      expect(record.store, JSON.stringify(record)).not.toMatch(/removed at the end of the run|left on the volume/u);
      const dir = join(record.store, 'leg2');
      const markerName = readdirSync(dir).find((name) => name.startsWith('scrub-'));
      expect(markerName).toBeDefined();
      const marker = JSON.parse(readFileSync(join(dir, markerName ?? ''), 'utf8')) as {
        credential: string; removed: number; files: number;
        parts: { name: string; beforeBytes: number; beforeSha256: string; afterBytes: number; afterSha256: string }[];
      };
      expect(marker.removed).toBe(354);
      expect(marker.files).toBe(6);
      expect(marker.parts.map((part) => part.name)).toEqual([
        'access-2026-03-01-000.jsonl', 'access-2026-03-01-001.jsonl', 'access-2026-03-01-002.jsonl',
        'journal-000.jsonl', 'journal-001.jsonl', 'journal-002.jsonl',
      ]);
      const subject = marker.credential;
      const peer = '{"t":1772323200000,"rid":"drill-journal-peer","cred":"journal-peer","auth":"bearer","scope":"complete","m":"POST","p":"/v1/chat/completions","rcp":null,"nce":"journal-peer","st":200,"dur":1,"deny":null,"end":"served"}\n';
      const foreign = '{"cred":"journal-other","note":"café"}\n';
      const malformed = `{"cred":"${subject}","note":"unfinished café\n`;
      expect(readFileSync(join(dir, 'journal-000.jsonl'))).toEqual(Buffer.from(peer + foreign + malformed));
      expect(readFileSync(join(dir, 'journal-002.jsonl'))).toEqual(Buffer.from(`{"cred":"${subject}","note":"torn café\n`));
      expect(existsSync(join(dir, 'journal-001.jsonl'))).toBe(false);
      expect(existsSync(join(dir, 'access-2026-03-01-002.jsonl'))).toBe(false);
      expect(readFileSync(join(dir, 'access-not-a-part.jsonl'), 'utf8')).toBe(`{"cred":"${subject}"}\n`);
      for (const name of ['access-2026-03-01-000.jsonl', 'access-2026-03-01-001.jsonl']) {
        const lines = readFileSync(join(dir, name), 'utf8').split('\n').filter(Boolean);
        const invalid: string[] = [];
        for (const line of lines) {
          let parsed: { cred?: unknown };
          try {
            parsed = JSON.parse(line) as { cred?: unknown };
          } catch {
            invalid.push(line);
            continue;
          }
          expect(parsed.cred).not.toBe(subject);
        }
        expect(invalid).toEqual(Array<string>(2).fill(`{"cred":"${subject}","note":"coupée en writing \u{1F600}`));
      }
      for (const part of marker.parts) {
        const path = join(dir, part.name);
        const bytes = existsSync(path) ? readFileSync(path) : Buffer.alloc(0);
        expect(part.beforeBytes).toBeGreaterThan(bytes.length);
        expect(part.beforeSha256).toMatch(/^[0-9a-f]{64}$/u);
        expect(part.afterBytes).toBe(bytes.length);
        expect(part.afterSha256).toBe(createHash('sha256').update(bytes).digest('hex'));
      }
      expect(status, stdout).toBe(0);
    } finally {
      rmSync(record.store, { recursive: true, force: true });
    }
  });

  it('never waits for a keypress when it has no terminal, even when asked to step', { timeout: CEILING }, () => {
    const { status, stdout } = runDrill('stepped', ['--step']);
    expect(status).toBe(0);
    const pauses = stdout.split('\n').filter((line) => line.includes('pause before'));
    expect(pauses).toHaveLength(5);
    for (const line of pauses) expect(line).toContain('skipped');
  });

  it.each(['empty', 'another-receipt'])('refuses restored %s bytes under the requested receipt id', { timeout: CEILING }, (body) => {
    const { status, stdout, record } = runInjectedDrill(`restore-${body}`, 5, `
      import { registerHooks } from 'node:module';
      registerHooks({ resolve(specifier, context, nextResolve) {
        const resolved = nextResolve(specifier, context);
        if (specifier !== '@ashaveri/signerd' || !context.parentURL?.endsWith('/rights-drill/legs.ts')) return resolved;
        const source = 'export * from ' + JSON.stringify(resolved.url) + ';'
          + 'import { openFileReceiptStore as open } from ' + JSON.stringify(resolved.url) + ';'
          + 'export async function openFileReceiptStore(options) {'
          + 'const store = await open(options);'
          + 'if (options.dir.endsWith("copy-whole")) store.get = async () => '
          + ${JSON.stringify(body === 'empty' ? 'new Uint8Array()' : 'new TextEncoder().encode("a synthetic receipt body 0")')}
          + '; return store; }';
        return { url: 'data:text/javascript,' + encodeURIComponent(source), shortCircuit: true };
      }});
    `);
    expect(status, stdout).toBe(1);
    const restored = record.legs[0];
    expect(restored?.verdict).toBe('NOT EXERCISED');
    expect(restored && named(restored, 'every restored receipt matches its seeded bytes')?.passed).toBe(false);
    expect(record.legs[1]?.verdict).toBe('NOT BUILT');
  });

  it.each([1, 3])('closes a failed live leg %i and files its outcome before continuing', { timeout: CEILING }, (leg) => {
    const source = leg === 1 ? `
      import http from 'node:http';
      import { syncBuiltinESMExports } from 'node:module';
      const original = http.request;
      http.request = function (...args) {
        const request = original.apply(this, args);
        process.nextTick(() => request.destroy(new Error('synthetic request failure')));
        return request;
      };
      syncBuiltinESMExports();
    ` : `
      import fs from 'node:fs/promises';
      import net from 'node:net';
      import { syncBuiltinESMExports } from 'node:module';
      let listening = false;
      const emit = net.Server.prototype.emit;
      net.Server.prototype.emit = function (event, ...args) {
        if (event === 'listening') listening = true;
        return emit.call(this, event, ...args);
      };
      const original = fs.readdir;
      fs.readdir = async function (path, ...args) {
        if (listening && String(path).replaceAll(String.fromCharCode(92), '/').endsWith('/leg3/access')) throw new Error('synthetic snapshot failure after startup');
        return original.call(this, path, ...args);
      };
      syncBuiltinESMExports();
    `;
    const { status, stdout, record } = runInjectedDrill(`failure-${String(leg)}`, leg, source);
    expect(status, stdout).toBe(1);
    expect(record.counts.failed).toBe(1);
    expect(record.legs.map((entry) => [entry.leg, entry.verdict])).toEqual([[leg, 'NOT EXERCISED'], [6, 'NOT BUILT']]);
    expect(record.legs[0]?.checks.some((entry) => !entry.passed && entry.observed.includes(leg === 1 ? 'synthetic request failure' : 'synthetic snapshot failure'))).toBe(true);
    const store = stdout.split('\n').find((line) => line.startsWith('temporary store: '))?.slice('temporary store: '.length);
    expect(store).toBeDefined();
    expect(existsSync(store ?? '')).toBe(false);
  });

  it.each(['traffic', 'scrub'])('settles both concurrent operations before closing after a %s failure', { timeout: CEILING }, (failed) => {
    const tracePath = join(tempDir, `concurrent-${failed}.json`);
    const { status, stdout, record } = runInjectedDrill(`concurrent-${failed}`, 3, `
      import http from 'node:http';
      import net from 'node:net';
      import childProcess from 'node:child_process';
      import { writeFileSync } from 'node:fs';
      import { syncBuiltinESMExports } from 'node:module';
      let activeRequests = 0;
      let requests = 0;
      let scrubStarted = false;
      let scrubSettled = false;
      const originalRequest = http.request;
      http.request = function (options, callback) {
        requests += 1;
        activeRequests += 1;
        let done = false;
        const settled = () => { if (!done) { done = true; activeRequests -= 1; } };
        const request = originalRequest.call(this, options, (response) => {
          response.once('end', settled);
          callback(response);
        });
        request.once('error', settled);
        if (${JSON.stringify(failed)} === 'traffic' && requests === 13) {
          process.nextTick(() => request.destroy(new Error(scrubStarted ? 'synthetic concurrent traffic failure' : 'traffic failed before scrub started')));
        }
        return request;
      };
      const originalSpawn = childProcess.spawn;
      childProcess.spawn = function (command, args, options) {
        const scrub = args.includes('scrub') && !scrubStarted;
        if (scrub) scrubStarted = true;
        const child = originalSpawn.call(this, scrub && ${JSON.stringify(failed)} === 'scrub' ? command + '.missing' : command, args, options);
        if (scrub) {
          child.once('error', () => { scrubSettled = true; });
          child.once('close', () => { scrubSettled = true; });
        }
        return child;
      };
      const originalClose = net.Server.prototype.close;
      net.Server.prototype.close = function (...args) {
        writeFileSync(${JSON.stringify(tracePath)}, JSON.stringify({ activeRequests, requests, scrubStarted, scrubSettled }));
        return originalClose.apply(this, args);
      };
      syncBuiltinESMExports();
    `);
    expect(status, stdout).toBe(1);
    expect(record.legs.map((leg) => [leg.leg, leg.verdict])).toEqual([[3, 'NOT EXERCISED'], [6, 'NOT BUILT']]);
    const trace = JSON.parse(readFileSync(tracePath, 'utf8')) as Record<string, unknown>;
    expect(trace).toEqual({ activeRequests: 0, requests: failed === 'traffic' ? 13 : 36, scrubStarted: true, scrubSettled: true });
    expect(record.legs[0]?.checks[0]?.observed).toContain(failed === 'traffic' ? 'synthetic concurrent traffic failure' : 'ENOENT');
  });

  it('refuses in one line before it builds anything when the operator names no record path', { timeout: spawnCeilingForCalls(1, 15_000) }, () => {
    noteSpawn(15_000);
    const refusal = 'drill: --record wants a file path the operator names: the record outlives the store this run removes, so put it in a directory the operator keeps records in, never in the temporary directory this run cleans up.';
    const result = spawnSync(process.execPath, [DRILL, '--only', '6'], { encoding: 'utf8', timeout: 15_000, killSignal: 'SIGKILL', stdio: ['ignore', 'pipe', 'pipe'] });
    expect(result.error).toBeUndefined();
    expect(result.status, result.stdout).toBe(1);
    // Asserted as the whole of stdout rather than a line inside it: the run says this one sentence and
    // nothing else, so a reader meets the refusal and not a code frame, and nothing was built or filed.
    expect(result.stdout).toBe(`${refusal}\n`);
    expect(result.stderr).toBe('');
    expect(result.stdout).not.toContain('Error:');
    expect(result.stdout).not.toContain('\n    at ');
    expect(result.stdout).not.toContain('temporary store: ');
    expect(result.stdout).not.toContain('record: ');
    expect(tableRows(result.stdout)).toHaveLength(0);
  });

  it('refuses a record path that lands inside the checkout the drill was run from', { timeout: spawnCeilingForCalls(1, 15_000) }, () => {
    noteSpawn(15_000);
    const refusal = 'drill: --record names a file inside this checkout: the record is the evidence this run leaves, and a repository is nowhere to keep it. Name a directory outside the tree this command runs in.';
    const inside = join(CHECKOUT, 'packages', 'cli', 'rights-drill-record.json');
    const result = spawnSync(process.execPath, [DRILL, '--only', '6', '--record', inside], { encoding: 'utf8', timeout: 15_000, killSignal: 'SIGKILL', stdio: ['ignore', 'pipe', 'pipe'] });
    expect(result.error).toBeUndefined();
    expect(result.status, result.stdout).toBe(1);
    expect(result.stdout).toBe(`${refusal}\n`);
    expect(result.stderr).toBe('');
    expect(existsSync(inside), `the drill filed a record inside the checkout at ${inside}`).toBe(false);
  });

  it('files the record at the path it was told, past the store the run removes', { timeout: CEILING }, () => {
    // The parent directory does not exist yet, so a record that turns up here arrived where it was named.
    const namedPath = join(tempDir, 'operator-named', 'exercise-6.json');
    expect(existsSync(join(tempDir, 'operator-named'))).toBe(false);
    noteSpawn(SPAWN_DEADLINE_MS);
    const result = spawnSync(process.execPath, [DRILL, '--only', '6', '--record', namedPath], { encoding: 'utf8', timeout: SPAWN_DEADLINE_MS, killSignal: 'SIGKILL', stdio: ['ignore', 'pipe', 'pipe'] });
    expect(result.error).toBeUndefined();
    expect(result.stdout).toContain(`record: ${namedPath}`);
    expect(result.status, result.stdout).toBe(0);
    expect(existsSync(namedPath), `no record at the path the flag named: ${namedPath}`).toBe(true);
    const record = JSON.parse(readFileSync(namedPath, 'utf8')) as DrillRecord;
    expect(record.legs.map((leg) => leg.leg)).toEqual([6]);
    expect(record.legs[0]?.verdict).toBe('NOT BUILT');
    const store = result.stdout.split('\n').find((line) => line.startsWith('temporary store: '))?.slice('temporary store: '.length);
    expect(store).toBeDefined();
    expect(existsSync(store ?? ''), 'the run left the store it built').toBe(false);
    expect(record.store).not.toContain('operator-named');
  });

  it('answers --help without a record path and promises no default one', { timeout: spawnCeilingForCalls(1, 15_000) }, () => {
    noteSpawn(15_000);
    const result = spawnSync(process.execPath, [DRILL, '--help'], { encoding: 'utf8', timeout: 15_000, killSignal: 'SIGKILL', stdio: ['ignore', 'pipe', 'pipe'] });
    expect(result.error).toBeUndefined();
    expect(result.status, result.stdout).toBe(0);
    expect(result.stdout).toContain('usage: node scripts/rights-drill/drill.ts --record <file> [options]');
    expect(result.stdout).toContain('--record <file>   Required.');
    // The required flag must not swallow the help an operator reads to learn the flag is required.
    expect(result.stdout).not.toContain('drill: --record wants a file path');
    expect(result.stdout).not.toContain('Default: a file in the system temporary directory');
    // The help states where a name lands, because the drill resolves it against its own working
    // directory and that is not the directory an operator read the instruction in.
    expect(result.stdout).toMatch(/--record <file>[\s\S]{0,240}inside this\s+checkout/);
  });

  it('answers --help ahead of a malformed argument that would otherwise throw', { timeout: spawnCeilingForCalls(1, 15_000) }, () => {
    noteSpawn(15_000);
    // `--record` with no value is a parse error on its own, but an operator who
    // asked for help is owed the help rather than a code frame about a flag.
    const result = spawnSync(process.execPath, [DRILL, '--help', '--record'], { encoding: 'utf8', timeout: 15_000, killSignal: 'SIGKILL', stdio: ['ignore', 'pipe', 'pipe'] });
    expect(result.error).toBeUndefined();
    expect(result.status, `${result.stdout}${result.stderr}`).toBe(0);
    expect(result.stdout).toContain('usage: node scripts/rights-drill/drill.ts --record <file> [options]');
    expect(result.stdout).not.toContain('Error:');
    expect(result.stderr).not.toContain('\n    at ');
  });

  it('says a refused argument once, in the words the script chose, with no code frame', { timeout: spawnCeilingForCalls(1, 15_000) }, () => {
    noteSpawn(15_000);
    const result = spawnSync(process.execPath, [DRILL, '--bogus'], { encoding: 'utf8', timeout: 15_000, killSignal: 'SIGKILL', stdio: ['ignore', 'pipe', 'pipe'] });
    expect(result.error).toBeUndefined();
    expect(result.status, result.stdout).toBe(1);
    // Every refusal in this script is written with its own `drill: ` lead, so the
    // handler that prints one adds nothing: a doubled prefix and a stack turn an
    // operator's forgotten flag into what reads as a crash.
    expect(result.stdout).toBe('drill: unexpected argument \'--bogus\'\n');
    expect(result.stdout).not.toContain('Error:');
    expect(result.stdout).not.toContain('\n    at ');
  });

  it('keeps the frame and the attribution for a failure no message was written for', { timeout: spawnCeilingForCalls(1, 15_000) }, () => {
    noteSpawn(15_000);
    // A name whose parent is a regular file reaches the record write with an errno
    // no `drill:` sentence exists for, and that one is this script's defect to show.
    const blocked = join(tempDir, 'not-a-directory');
    writeFileSync(blocked, 'a file where a directory was asked for');
    const result = spawnSync(process.execPath, [DRILL, '--only', '6', '--record', join(blocked, 'nested', 'record.json')], { encoding: 'utf8', timeout: 15_000, killSignal: 'SIGKILL', stdio: ['ignore', 'pipe', 'pipe'] });
    expect(result.error).toBeUndefined();
    expect(result.status, result.stdout).toBe(1);
    expect(result.stdout).toContain('drill: ');
    expect(result.stdout).toMatch(/ENOTDIR|EEXIST|EPERM|ENOTFILE/u);
    expect(result.stdout).toContain('\n    at ');
    // The throw this case drives sits between the drawing of the store and the statement that removed it, so
    // it is the shape the hand-back exists for: a run that never filed its record still owes the volume it
    // drew, and the store it printed is gone by the time the process answers.
    const store = result.stdout.split('\n').find((line) => line.startsWith('temporary store: '))?.slice('temporary store: '.length);
    expect(store, result.stdout).toBeDefined();
    expect(existsSync(store ?? ''), `a drill whose record write threw left its store at ${String(store)}`).toBe(false);
  });

  it('refuses a clean verdict over a store the volume would not give back', { timeout: CEILING }, () => {
    const { status, stdout, stderr, record } = runInjectedDrill('stuck-store', 6, stuckStorePreload(null));
    const store = stdout.split('\n').find((line) => line.startsWith('temporary store: '))?.slice('temporary store: '.length);
    expect(store, stdout).toBeDefined();
    try {
      expect(record.counts.failed, stdout).toBe(0);
      // The record is filed after the hand-back has settled, so beside a directory that is demonstrably still
      // on the volume it states the refusal the file system gave rather than the removal the run meant. The
      // evidence and the host agree, and the exit status answers the same fact the member now carries.
      expect(record.store, JSON.stringify(record)).toBe(`${String(store)} (left on the volume: EBUSY resource busy or locked, rmSync)`);
      expect(existsSync(store ?? ''), 'the store was removed after all, so nothing here was stranded').toBe(true);
      expect(stderr, `${stdout}\n${stderr}`).toContain(`store left on the volume: the run could not remove ${String(store)}`);
      expect(stderr).toContain('EBUSY');
      expect(stdout, `${stdout}\n${stderr}`).toContain('the store this run drew is still on the volume');
      expect(status, `a drill that left its store on the volume reported a clean run:\n${stdout}\n${stderr}`).toBe(1);
    } finally {
      if (store !== undefined) giveStoreBack(store);
    }
    expect(existsSync(store ?? ''), 'the store this case stranded stayed behind').toBe(false);
  });

  it('reports a store that came back on a later ask as removed', { timeout: CEILING }, () => {
    // The other half of the wait: an ask the host refuses once and the next one grants. Without this the
    // recovery the loop is written for is a branch no run completes, and the record's removed state would be
    // asserted only by runs that never had to wait for anything.
    const { status, stdout, stderr, record } = runInjectedDrill('stuck-once', 6, stuckStorePreload(1));
    const store = stdout.split('\n').find((line) => line.startsWith('temporary store: '))?.slice('temporary store: '.length);
    expect(store, stdout).toBeDefined();
    try {
      expect(record.counts.failed, stdout).toBe(0);
      expect(record.store, JSON.stringify(record)).toBe(`${String(store)} (removed at the end of the run)`);
      expect(existsSync(store ?? ''), `a store the second ask freed stayed behind at ${String(store)}`).toBe(false);
      expect(stderr, `${stdout}\n${stderr}`).not.toContain('store left on the volume');
      expect(stdout).not.toContain('still on the volume');
      expect(status, `a drill whose store came back on the next ask failed the run:\n${stdout}\n${stderr}`).toBe(0);
    } finally {
      if (store !== undefined) giveStoreBack(store);
    }
  });

  it('accounts for a stranded store on the path where the body itself threw', { timeout: spawnCeilingForCalls(1, 15_000) }, () => {
    noteSpawn(15_000);
    // The double fault: the record path is unusable, so the body throws on its way to the table's end, and the
    // volume the run drew will not come back either. The hand-back and its account sit in the `finally`, so
    // unwinding reaches them, and the error the body was carrying still arrives with its frames rather than
    // being buried behind the report of a record that could not be written.
    const blocked = join(tempDir, 'stranded-and-unwritable');
    writeFileSync(blocked, 'a file where a directory was asked for');
    const preload = join(tempDir, 'stranded-unwinding.mjs');
    writeFileSync(preload, stuckStorePreload(null));
    const result = spawnSync(process.execPath, ['--import', pathToFileURL(preload).href, DRILL, '--only', '6', '--record', join(blocked, 'nested', 'record.json')], { encoding: 'utf8', timeout: 15_000, killSignal: 'SIGKILL', stdio: ['ignore', 'pipe', 'pipe'] });
    const store = result.stdout.split('\n').find((line) => line.startsWith('temporary store: '))?.slice('temporary store: '.length);
    expect(result.error).toBeUndefined();
    expect(store, result.stdout).toBeDefined();
    try {
      expect(result.stderr, `${result.stdout}\n${result.stderr}`).toContain(`store left on the volume: the run could not remove ${String(store)}`);
      expect(result.stderr).toContain('EBUSY');
      expect(result.stdout, `${result.stdout}\n${result.stderr}`).toContain('the store this run drew is still on the volume');
      expect(result.stdout).toContain('drill: ');
      expect(result.stdout).toMatch(/ENOTDIR|EEXIST|EPERM|ENOTFILE/u);
      expect(result.stdout).toContain('\n    at ');
      expect(result.status, `a run that stranded its store while unwinding answered clean:\n${result.stdout}\n${result.stderr}`).toBe(1);
      expect(existsSync(store ?? ''), 'the store went after all, so this run never drove the double fault').toBe(true);
    } finally {
      if (store !== undefined) giveStoreBack(store);
    }
    expect(existsSync(store ?? ''), 'the store this case stranded stayed behind').toBe(false);
  });

  it('names the record it could not write rather than the one it owed', { timeout: spawnCeilingForCalls(1, 15_000) }, () => {
    noteSpawn(15_000);
    // A directory named where an operator meant a file: the legs run, the store comes back, and the one thing
    // this command exists to leave behind cannot be written. A run that files nothing says so and refuses a
    // clean exit, rather than printing a record path no reader will ever find at the end of the run.
    const named = join(tempDir, 'record-is-a-directory');
    mkdirSync(named);
    const result = spawnSync(process.execPath, [DRILL, '--only', '6', '--record', named], { encoding: 'utf8', timeout: 15_000, killSignal: 'SIGKILL', stdio: ['ignore', 'pipe', 'pipe'] });
    expect(result.error).toBeUndefined();
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(1);
    expect(result.stderr, result.stdout).toContain(`record not filed: the run could not write ${named}`);
    expect(result.stdout).toContain('this run filed no record');
    // The store still goes back: a run that cannot file its account owes the volume all the same, and the
    // fault is reported beside the exit status rather than in place of the run's own ending.
    const store = result.stdout.split('\n').find((line) => line.startsWith('temporary store: '))?.slice('temporary store: '.length);
    expect(store, result.stdout).toBeDefined();
    expect(existsSync(store ?? ''), `a drill that filed nothing kept its store at ${String(store)}`).toBe(false);
  });

  it('runs one leg at a time and reports only that leg', { timeout: CEILING }, () => {
    const { status, record, stdout } = runDrill('one-leg', ['--only', '6']);
    expect(status, stdout).toBe(0);
    expect(record.legs).toHaveLength(1);
    expect(record.legs[0]?.verdict).toBe('NOT BUILT');
    expect(record.counts.legs).toBe(1);
    expect(tableRows(stdout)).toHaveLength(1);
  });
});
