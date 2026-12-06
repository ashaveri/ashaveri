import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { releaseVolumes } from './support/volume-release.js';

/**
 * Which volumes the gateway suites take out of the temporary root, and where each one is promised back.
 *
 * Nothing a case asserts depends on whether a directory came back, so the counts a maintainer reads off the
 * root are the only witness for the hand-back itself and they cannot be watched from inside a run. What can
 * be watched is the pairing those counts rest on: a suite that draws a volume holds its name from the moment
 * the volume exists, in a registry some hook drains or in a hand-back the unwinding reaches. Delete a
 * registration line, or delete the hook that reads it, and the cases below go red instead of the root quietly
 * filling up again a hundred runs later.
 *
 * The tables are the census, transcribed rather than recounted: thirty-five root-level drawings across
 * thirty-two files, and both spellings of a root drawing are in that count. Thirty take the volume through the
 * promise-returning call, spread over twenty-seven files, and twenty-three of those hand their name straight to a
 * registry. Five take it through the synchronous call, one per file, each held in a module-scope name a module
 * `afterAll` removes. The remaining seven async sites are held by a `finally`, an `afterAll` or a module-scope
 * variable a hook empties, which is why they are not in the registry tables. A drawing that belongs to neither
 * group is a directory nobody promised back, and the first case is the one that says so.
 *
 * The pattern asks for `tmpdir()` as the parent, so a directory drawn *inside* a volume already counted is not a
 * second site: `cli.test.ts` makes two of those, and each goes back with the parent that holds it.
 *
 * The five cases above read sources, so they can say a registration line exists and cannot say what becomes of
 * a name the file system refused. The describe at the foot of this file is the one case that runs the helper
 * instead of reading it, and it is here for that refusal.
 */

const TEST_DIR = fileURLToPath(new URL('./', import.meta.url));

/**
 * Every root-level drawing in the gateway suites, by file, with the prefix the name is drawn under. Both
 * spellings are matched: the promise-returning call and the synchronous one draw the same directory out of the
 * same root, and a guard that read only the first let the second arrive unregistered without a word.
 */
const DRAWING = /mkdtemp(?:Sync)?\(join\(tmpdir\(\), 'ashaveri-[^']*'\)/gu;

/** The same two spellings, read out of one line so a drawing knows which form the census filed it under. */
const PREFIX = /mkdtemp(?:Sync)?\(join\(tmpdir\(\), '(ashaveri-[^']*)'\)/u;

/** A drawing whose name goes to a registry on the next line, rather than to a variable. */
const REGISTERING = /(?:^|[^\w$])([A-Za-z][A-Za-z0-9]*)\.push\(/u;

/**
 * The twelve drawings that hold their volume somewhere other than a registry, named by file and prefix so a new
 * one cannot hide among them. Each is removed by the hand-back its file says so in. The last five take the
 * volume synchronously into a module-scope name that a module `afterAll` removes.
 */
const DRAINED_ELSEWHERE: readonly (readonly [string, string])[] = [
  ['access-line-arrival.test.ts', 'ashaveri-flush-witness-'],
  ['gateway.test.ts', 'ashaveri-gateway-'],
  ['gateway.test.ts', 'ashaveri-clock-'],
  ['intake-guard.test.ts', 'ashaveri-intake-guard-'],
  ['intake-guard.test.ts', 'ashaveri-intake-guard-file-'],
  ['namespace-retirement.test.ts', 'ashaveri-namespace-retirement-'],
  ['support/checkpoint-drill.ts', 'ashaveri-checkpoint-drill-'],
  ['cli.test.ts', 'ashaveri-signerd-'],
  ['dstack.test.ts', 'ashaveri-evidence-'],
  ['instruction-record.test.ts', 'ashaveri-instruction-'],
  ['weights-route.test.ts', 'ashaveri-weights-route-'],
  ['weights.test.ts', 'ashaveri-weights-'],
];

interface Drawing {
  readonly file: string;
  readonly prefix: string;
  readonly line: number;
  readonly registry: string | null;
  readonly sync: boolean;
}

/** Every `.ts` file under the gateway suites, by path relative to this directory. */
function sources(): string[] {
  const found: string[] = [];
  const walk = (dir: string, prefix: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const rel = prefix === '' ? entry.name : `${prefix}/${entry.name}`;
      if (entry.isDirectory()) walk(join(dir, entry.name), rel);
      else if (entry.name.endsWith('.ts')) found.push(rel);
    }
  };
  walk(TEST_DIR, '');
  return found.sort();
}

/**
 * One drawing per line that takes a volume out of the root, and the registry it names itself to if any. A
 * drawing counts as registered only if it hands the name over before it waits for anything, since a case that
 * failed on the way to a later registration is the whole reason the registration exists. Four lines is the
 * widest synchronous run between a drawing and its push in these suites. The lines arrive as text so the rule
 * can be driven on a source that is not on disk.
 */
function drawingsFrom(rel: string, lines: string[]): Drawing[] {
  const out: Drawing[] = [];
  lines.forEach((line, index) => {
    DRAWING.lastIndex = 0;
    if (!DRAWING.test(line)) return;
    const prefix = (line.match(PREFIX) ?? ['', 'unknown'])[1] ?? 'unknown';
    let registry: string | null = null;
    for (let at = index + 1; at <= Math.min(index + 4, lines.length - 1); at += 1) {
      const next = lines[at] ?? '';
      if (next.trim().length === 0 || /^\s*(\/\/|\*|\/\*)/u.test(next)) continue;
      const named = next.match(REGISTERING);
      if (named !== null) {
        registry = named[1] ?? 'unknown';
        break;
      }
      if (/\bawait\b/u.test(next) || next.trim() === 'try {') break;
    }
    out.push({ file: rel, prefix, line: index + 1, registry, sync: line.includes('mkdtempSync(') });
  });
  return out;
}

/** The drawings of one suite file on disk. */
function drawingsIn(rel: string): Drawing[] {
  return drawingsFrom(rel, readFileSync(join(TEST_DIR, rel), 'utf8').split('\n'));
}

function everyDrawing(): Drawing[] {
  return sources().flatMap((rel) => drawingsIn(rel));
}

describe('the volumes the gateway suites take out of the temporary root', () => {
  it('are drawn at the sites this file counts, and nowhere else', () => {
    const drawn = everyDrawing();
    const registered = drawn.filter((one) => one.registry !== null);
    const elsewhere = drawn.filter((one) => one.registry === null).map((one) => `${one.file}:${one.prefix}`).sort();
    const synchronous = drawn.filter((one) => one.sync).map((one) => `${one.file}:${one.prefix}`).sort();
    expect(drawn).toHaveLength(35);
    expect(registered).toHaveLength(23);
    expect(synchronous).toEqual([
      'cli.test.ts:ashaveri-signerd-',
      'dstack.test.ts:ashaveri-evidence-',
      'instruction-record.test.ts:ashaveri-instruction-',
      'weights-route.test.ts:ashaveri-weights-route-',
      'weights.test.ts:ashaveri-weights-',
    ]);
    // A drawing that appears without being added here is a volume nobody has said a word about, and the only
    // other way to learn of one is to count the names left in the temporary root after a run, which nothing
    // does on a green night. That counting is what this table replaces.
    expect(elsewhere).toEqual(DRAINED_ELSEWHERE.map(([file, prefix]) => `${file}:${prefix}`).sort());
  });

  /**
   * The class the guard above could not see until its pattern took both spellings: a root drawing made with the
   * synchronous call, held in nothing but a name. The three sources here are text handed to the classifier, never
   * files in this directory, which is why the census above does not count them.
   */
  it('counts a root-level drawing in either form, so an unregistered synchronous one cannot hide', () => {
    const syncCall = ['mkdtemp', 'Sync'].join('');
    const root = ['tmpdir', '()'].join('');
    const rootDraw = (callee: string): string => `const dir = ${callee}(join(${root}, 'ashaveri-witness-'));`;
    const unregistered = drawingsFrom('witness.test.ts', [rootDraw(syncCall), 'expect(1).toBe(1);']);
    const asynchronous = drawingsFrom('witness.test.ts', [rootDraw('mkdtemp'), 'expect(1).toBe(1);']);
    const intoRegistry = drawingsFrom('witness.test.ts', [rootDraw(syncCall), 'swept.push(dir);']);
    const insideAVolume = drawingsFrom('witness.test.ts', [`const dir = ${syncCall}(join(tempDir, 'inner-'));`]);

    // The synchronous site is in the census, and it is in it as a drawing nothing registered.
    expect(unregistered).toHaveLength(1);
    expect(unregistered[0]?.sync).toBe(true);
    expect(unregistered[0]?.registry).toBeNull();
    expect(unregistered[0]?.prefix).toBe('ashaveri-witness-');
    expect(asynchronous).toHaveLength(1);
    expect(asynchronous[0]?.sync).toBe(false);
    expect(intoRegistry).toHaveLength(1);
    expect(intoRegistry[0]?.registry).toBe('swept');

    // And a site of that shape is what the first case fails on: the unregistered form lands in the list that
    // has to equal the table, and this witness name is not in the table, so an unlisted one is refused.
    const unlisted = `${String(unregistered[0]?.file)}:${String(unregistered[0]?.prefix)}`;
    expect(unlisted).toBe('witness.test.ts:ashaveri-witness-');
    expect(DRAINED_ELSEWHERE.map(([file, prefix]) => `${file}:${prefix}`)).not.toContain(unlisted);

    // A directory drawn inside a volume the census already counts is not a second drawing out of the root.
    expect(insideAVolume).toEqual([]);
  });

  it('hand their name to a registry before they wait for anything else', () => {
    const loosed = everyDrawing().filter((one) => one.registry !== null).map((one) => `${one.file}:${one.prefix} -> ${String(one.registry)}`).sort();
    expect(loosed).toEqual([
      'access-file.test.ts:ashaveri-creds- -> swept',
      'access-journal.test.ts:ashaveri-journal- -> swept',
      'access-line-arrival.test.ts:ashaveri-end- -> swept',
      'access-line.test.ts:ashaveri-access-line- -> swept',
      'aclog-inspect.test.ts:ashaveri-aclog-inspect- -> swept',
      'aclog.test.ts:ashaveri-aclog- -> swept',
      'admission.test.ts:ashaveri-admission- -> swept',
      'canary.test.ts:ashaveri-canary- -> swept',
      'epoch-journal-rotation.test.ts:ashaveri-epoch-journal-rotation- -> tilled',
      'epoch-journal-serving.test.ts:ashaveri-epoch-journal-serving- -> volumes',
      'epoch-journal.test.ts:ashaveri-epoch-journal- -> swept',
      'epoch-rotation-rehearsal.test.ts:ashaveri-epoch-rotation- -> tilled',
      'intake-reservation.test.ts:ashaveri-intake-reservation- -> directories',
      'pipeline.test.ts:ashaveri-pipeline- -> swept',
      'retention-evidence.test.ts:ashaveri-retention-evidence- -> created',
      'store-clock-claim.test.ts:ashaveri-clock-claim- -> created',
      'store-inspect.test.ts:ashaveri-inspect- -> created',
      'store-open-account.test.ts:ashaveri-open-account- -> created',
      'store-read-freshness.test.ts:ashaveri-read-freshness- -> directories',
      'store-sidecar.test.ts:ashaveri-sidecar- -> created',
      'store.test.ts:ashaveri-store- -> created',
      'time-source-state.test.ts:ashaveri-time-source-state- -> created',
      'time-source.test.ts:ashaveri-time-source- -> created',
    ].sort());
  });

  it('drain every registry they draw into, from a hook or a hand-back the unwinding reaches', () => {
    const held = new Map<string, Set<string>>();
    for (const one of everyDrawing()) {
      if (one.registry === null) continue;
      if (!held.has(one.file)) held.set(one.file, new Set());
      held.get(one.file)?.add(one.registry);
    }
    const unfed: string[] = [];
    for (const [file, registries] of [...held.entries()].sort()) {
      const source = readFileSync(join(TEST_DIR, file), 'utf8');
      for (const registry of [...registries].sort()) {
        // A registry is drained when something reads it back: the shared hand-back, a sweep that empties it,
        // or the file taking the batch out of it and removing that. Anything else leaves a drawn name in an
        // array nothing reads, which is a strand with extra steps.
        const reads = [
          `releaseVolumes(${registry})`,
          `${registry}.splice(`,
          `of ${registry})`,
          `= ${registry};`,
          `${registry}.map(`,
        ].some((shape) => source.includes(shape));
        const hook = /afterEach\(|afterAll\(|finally\s*\{/u.test(source);
        if (!reads || !hook) unfed.push(`${file}:${registry}`);
      }
    }
    expect(unfed).toEqual([]);
  });

  it('give back the volumes held outside a registry from a hand-back the unwinding reaches', () => {
    const unread: string[] = [];
    for (const [file, prefix] of [...DRAINED_ELSEWHERE].sort()) {
      const source = readFileSync(join(TEST_DIR, file), 'utf8');
      // The name reaches a removal without waiting for the case to finish: a `finally` that removes it, or a
      // hook that removes the variable it was stored in, by either of the two calls that remove a directory.
      const promised = /finally\s*\{[\s\S]{0,900}?\brm(?:Sync)?\(/u.test(source) || /after(?:Each|All)\(\s*(?:async\s*)?\(\s*\)\s*=>\s*\{[\s\S]{0,900}?\brm(?:Sync)?\(/u.test(source);
      if (!promised) unread.push(`${file}:${prefix}`);
    }
    expect(unread).toEqual([]);
  });
});

/**
 * What the injected removal was asked for, in the order it was asked, and which of those names it refuses.
 *
 * `eff520b` cut the two options that let a caller hand the helper its own removal and its own report, so the
 * only way left to the refusal branch is the one these suites already use wherever a file system has to
 * misbehave on purpose: replace `rm` in `node:fs/promises` for this file alone, and give the helper names
 * instead of directories. Nothing in this describe reaches the temporary root, which is why the directory
 * counts elsewhere on this branch stay the only instrument measuring what a real host gives back, and why a
 * case here cannot move one of them.
 */
const handBack = vi.hoisted(() => ({ refuses: [] as string[], asks: [] as string[] }));

vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs/promises')>();
  const rm: typeof actual.rm = async (path, options) => {
    const name = String(path);
    handBack.asks.push(name);
    if (handBack.refuses.includes(name)) {
      throw Object.assign(new Error('resource busy or locked, rm'), { code: 'EBUSY' });
    }
    return actual.rm(path, options);
  };
  return { ...actual, rm };
});

/** The sentence the helper owes a stranded volume, as its own file writes it. */
const ACCOUNT = 'volumes left on the root:';

describe('the hand-back over a name the volume refused to give up', () => {
  afterEach(() => {
    handBack.refuses = [];
    handBack.asks = [];
  });

  it('attempts every name it was given, keeps the refused one registered, and prints it', async () => {
    const gave = 'ashaveri-registration-gave';
    const stayed = 'ashaveri-registration-stayed';
    const registry = [gave, stayed];
    handBack.refuses = [stayed];
    // Spied rather than replaced, so the run's own output keeps flowing and the line this case reads is the
    // line a reader of a red suite would have seen anyway.
    const spy = vi.spyOn(process.stderr, 'write');
    try {
      await releaseVolumes(registry);
      const named = () => spy.mock.calls.map((call) => String(call[0])).filter((one) => one.includes(ACCOUNT)).join('');
      const first = named();

      // One refusal does not cost the rest of the batch: both names were asked, in the order the registry
      // held them, and the one that went was not put back.
      expect(handBack.asks).toEqual([gave, stayed]);
      // What stayed goes back where a hook reads it, so the registry is never quieter than the volume.
      expect(registry).toEqual([stayed]);
      expect(first).toContain(`${ACCOUNT} ${stayed} (EBUSY resource busy or locked, rm)`);
      expect(first, `the stranded account named the volume that came back: ${first}`).not.toContain(gave);

      // The account the cut left behind is the printed line, so a strand that printed nothing would be
      // invisible to every reader but the root itself.
      handBack.asks = [];
      handBack.refuses = [];
      await releaseVolumes(registry);
      expect(handBack.asks, 'a name pushed back onto the registry was never attempted again').toEqual([stayed]);
      expect(registry, 'the second drain did not empty the registry it had promised to try again').toEqual([]);
      expect(named(), 'a drain that gave everything back announced a strand of its own').toBe(first);
    } finally {
      spy.mockRestore();
    }
  });
});
