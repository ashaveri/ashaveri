import { createInterface } from 'node:readline';
import { mkdirSync, rmSync } from 'node:fs';
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  hostLine,
  legCoordinated,
  legHoldConflict,
  legNotification,
  legQuiesced,
  legRestore,
  legSubjectAccess,
  shipped,
  type ChildResult,
  type LegOutcome,
  type Run,
  type Verdict,
} from './legs.ts';

/**
 * Which legs of a rights exercise this estate can run today, against bytes nobody is.
 *
 * The plan's managed-custody offer is gated on privacy and operations approving the service and its
 * exceptions. That approval reads evidence, and the evidence is this: a leg that ships is run and its
 * observed numbers recorded, and a leg that does not ship is named as missing beside the exact refusal
 * the shipped code gives when it is asked for. Nothing here reports a leg as working because a document
 * says it should, and nothing here states that any duty is discharged: the rows say what a program did
 * to bytes in a temporary directory.
 *
 * Run it as `pnpm drill:rights --record <file>` from the workspace root, which builds first, and name
 * the record with an absolute path: the legs drive the built command, the built gateway and the built
 * store, because a drill that exercised a re-typed copy of them would be a claim about the copy.
 *
 * The screen gets a table and the failing lines. The full record, every check with its expectation and
 * its observation, every command with its exit status, and every note, goes to the file the operator
 * named with `--record`, whose path the run prints last. That record is the evidence this drill leaves,
 * so a run that was not told where to file it refuses: a path the platform chose would be a path the
 * platform is free to clean. Nothing the run builds for itself is written inside the repository, and no
 * identity is a person's.
 *
 * The run hands that store back whatever its legs reported, and a store the volume will not give back is a
 * failure of the run rather than a footnote: printed on stderr, named as the verdict on the screen, and
 * answered with a non-zero exit, because evidence filed over a store nobody can re-take is not evidence.
 */

/** What this run expects to be true of each leg, so a verdict that moved is a failure it reports. */
const LEGS: readonly { leg: number; built: boolean }[] = [
  { leg: 1, built: false },
  { leg: 2, built: true },
  { leg: 3, built: false },
  { leg: 4, built: true },
  { leg: 5, built: true },
  { leg: 6, built: false },
];

interface Options {
  record: string | null;
  keep: boolean;
  step: boolean;
  help: boolean;
  only: number[] | null;
}

const USAGE = `usage: node scripts/rights-drill/drill.ts --record <file> [options]

  --record <file>   Required. Where to write the full record. The name is taken as the command's own
                    working directory sees it, so pass an absolute path. A record filed inside this
                    checkout is refused: this is evidence, and a repository is nowhere to keep it.
  --keep            Leave the run's temporary store on the volume and print its path.
  --only <legs>     Comma-separated leg numbers to run, in order. Default: all six.
  --step            Wait for a keypress between legs. Only on a terminal: a piped or CI run never waits.
  --help            Print this and exit 0, without a record path.
`;

/** The tree this script runs inside, reached from its own module URL rather than from the caller's cwd. */
const CHECKOUT = resolve(fileURLToPath(new URL('.', import.meta.url)), '../../../..');

function parseArgs(argv: readonly string[]): Options {
  const options: Options = { record: null, keep: false, step: false, help: false, only: null };
  // Help is answered before any argument is judged: an operator who asked to read
  // the usage is owed it even when the rest of the line is malformed.
  if (argv.includes('--help') || argv.includes('-h')) {
    options.help = true;
    return options;
  }
  for (let at = 0; at < argv.length; at += 1) {
    const flag = argv[at];
    if (flag === '--help' || flag === '-h') options.help = true;
    else if (flag === '--keep') options.keep = true;
    else if (flag === '--step') options.step = true;
    else if (flag === '--record') {
      const value = argv[at + 1];
      if (value === undefined || value.startsWith('--')) throw new Error('drill: --record wants a file path');
      options.record = resolve(value);
      at += 1;
    } else if (flag === '--only') {
      const value = argv[at + 1];
      const legs = (value ?? '').split(',').map((one) => Number(one.trim()));
      if (legs.length === 0 || legs.some((one) => !Number.isInteger(one) || one < 1 || one > ORDER.length)) {
        throw new Error(`drill: --only wants leg numbers from 1 to ${String(ORDER.length)}`);
      }
      options.only = legs;
      at += 1;
    } else {
      throw new Error(`drill: unexpected argument '${String(flag)}'`);
    }
  }
  return options;
}

const say = (text: string): void => {
  process.stdout.write(`${text}\n`);
};

/**
 * How the run gives its store back.
 *
 * `RELEASE_ATTEMPTS` is the number of asks, not of retries, because a removal that answers `force: true` for a
 * directory already gone is a success: what is being waited out is a handle the platform has not finished
 * closing, which lets go within a few hundred milliseconds or not at all. The wait is a timer rather than a
 * spin, so a run on a loaded runner costs a child nothing it would not have spent anyway.
 */
const RELEASE_ATTEMPTS = 3;
const RELEASE_WAIT_MS = 150;

const wait = (ms: number): Promise<void> => new Promise((done) => { setTimeout(done, ms); });

/**
 * The pause an operator asked for, and only where an operator is present.
 *
 * Three conditions, because a drill that blocks on a keypress in a CI job is a hung job: the flag, a
 * terminal on both ends, and no continuous-integration environment. A piped run gets a line saying the
 * pause was skipped rather than a silence.
 */
async function pauseIfAsked(step: boolean, between: string): Promise<void> {
  if (!step) return;
  const interactive = process.stdin.isTTY === true && process.stdout.isTTY === true && process.env['CI'] === undefined;
  if (!interactive) {
    say(`  (pause before ${between} skipped: no terminal, or CI is set)`);
    return;
  }
  await new Promise<void>((done) => {
    const prompt = createInterface({ input: process.stdin, output: process.stdout });
    prompt.question(`  press enter to run ${between} `, () => {
      prompt.close();
      done();
    });
  });
}

function verdictOf(leg: LegOutcome, expected: boolean): Verdict {
  const passed = leg.checks.every((one) => one.passed);
  if (!passed) return 'NOT EXERCISED';
  return expected ? 'EXERCISED' : 'NOT BUILT';
}

function column(value: string, width: number): string {
  return value.length >= width ? value : `${value}${' '.repeat(width - value.length)}`;
}

function pad(value: string, width: number): string {
  return value.length >= width ? value : `${' '.repeat(width - value.length)}${value}`;
}

/** The table the screen shows: one row per leg, and the failed lines under it. */
function printTable(legs: readonly LegOutcome[]): void {
  say(`${column('leg', 3)}  ${column('mechanism', 26)}  ${column('verdict', 13)}  ${column('checks', 7)}  what was seen`);
  for (const leg of legs) {
    const failed = leg.checks.filter((one) => !one.passed).length;
    const count = `${String(leg.checks.length - failed)}/${String(leg.checks.length)}`;
    say(`${pad(String(leg.leg), 3)}  ${column(leg.name, 26)}  ${column(leg.verdict, 13)}  ${column(count, 7)}  ${leg.summary}`);
    for (const one of leg.checks) {
      if (one.passed) continue;
      say(`     FAILED  ${one.name}`);
      say(`             expected ${one.expect}`);
      say(`             observed ${one.observed}`);
    }
    for (const missing of leg.missing) {
      say(`     missing ${missing}`);
    }
  }
}

/**
 * The legs in the order they run, each labelled with what the pause before it is called.
 *
 * One leg at a time is selectable, because a leg that has to be read on a screen next to a failing check
 * is a leg somebody has to be able to run alone, and the whole drill otherwise boots a gateway.
 */
const ORDER: readonly { leg: number; name: string; pauseBefore: string; run: (run: Run) => Promise<LegOutcome> }[] = [
  { leg: 1, name: 'authorized subject access', pauseBefore: '', run: legSubjectAccess },
  { leg: 2, name: 'quiesced erasure', pauseBefore: 'the quiesced erasure', run: legQuiesced },
  { leg: 3, name: 'coordinated erasure', pauseBefore: 'the coordinated erasure', run: legCoordinated },
  { leg: 4, name: 'hold conflicts', pauseBefore: 'the hold conflict', run: legHoldConflict },
  { leg: 5, name: 'backup restoration', pauseBefore: 'the restore', run: legRestore },
  { leg: 6, name: 'processor notification', pauseBefore: 'the notification check', run: legNotification },
];

async function main(argv: readonly string[]): Promise<number> {
  const options = parseArgs(argv);
  if (options.help) {
    say(USAGE);
    return 0;
  }
  // The record outlives the store it describes, so the operator names where it goes and the run refuses
  // before it builds anything: a path the platform chose is a path the platform is free to clean, and a
  // path inside the checkout is evidence committed as source. Said in one line rather than a stack,
  // because a forgotten flag is the operator's to read, not this script's defect.
  if (options.record === null) {
    say('drill: --record wants a file path the operator names: the record outlives the store this run removes, so put it in a directory the operator keeps records in, never in the temporary directory this run cleans up.');
    return 1;
  }
  if (options.record === CHECKOUT || options.record.startsWith(CHECKOUT + sep)) {
    say('drill: --record names a file inside this checkout: the record is the evidence this run leaves, and a repository is nowhere to keep it. Name a directory outside the tree this command runs in.');
    return 1;
  }
  const recordPath = options.record;
  const here = fileURLToPath(new URL('.', import.meta.url));
  const cli = resolve(here, '../../dist/cli.js');
  const root = await mkdtemp(join(tmpdir(), 'ashaveri-rights-drill-'));
  // The store belongs to the run rather than to its verdict. Two questions decide the exit status: did every
  // leg report what the code did, and did the run get its volume back. A leg, the table or the record write
  // that throws still hands the directory back here, so nothing an operator reads as a clean run can be
  // resting on a store nobody has to give an account of.
  let verdict = 1;
  let stranded: string | null = null;
  try {
    const startedAt = new Date();
    const warnings: { code: string; message: string }[] = [];
    process.on('warning', (warning) => {
      warnings.push({ code: 'code' in warning ? String(warning.code) : warning.name, message: warning.message });
    });
    const run: Run = {
      dir(name: string): string {
        const dir = join(root, name);
        mkdirSync(dir, { recursive: true });
        return dir;
      },
      shipped(args: readonly string[]): Promise<ChildResult> {
        return shipped(cli, args);
      },
    };

    say(`rights exercise drill, synthetic identities only, started ${startedAt.toISOString()}`);
    say(`${hostLine()}`);
    say(`temporary store: ${root}`);

    const legs: LegOutcome[] = [];
    for (const entry of ORDER) {
      if (options.only !== null && !options.only.includes(entry.leg)) continue;
      if (entry.pauseBefore.length > 0) await pauseIfAsked(options.step, entry.pauseBefore);
      try {
        legs.push(await entry.run(run));
      } catch (error) {
        legs.push({
          leg: entry.leg,
          name: entry.name,
          built: LEGS.find((one) => one.leg === entry.leg)!.built,
          verdict: 'NOT EXERCISED',
          summary: 'the leg stopped before its observations were complete',
          checks: [{ name: 'the leg completes', expect: 'no exception', observed: error instanceof Error ? error.message : String(error), passed: false }],
          commands: [],
          notes: [],
          missing: [],
        });
      }
    }

    const settled = legs.map((leg) => ({ ...leg, verdict: verdictOf(leg, (LEGS.find((one) => one.leg === leg.leg) ?? { built: leg.built }).built) }));
    printTable(settled);

    const finishedAt = new Date();
    const counts = {
      legs: settled.length,
      exercised: settled.filter((one) => one.verdict === 'EXERCISED').length,
      not_built: settled.filter((one) => one.verdict === 'NOT BUILT').length,
      failed: settled.filter((one) => one.verdict === 'NOT EXERCISED').length,
      checks: settled.reduce((sum, one) => sum + one.checks.length, 0),
      checks_failed: settled.reduce((sum, one) => sum + one.checks.filter((each) => !each.passed).length, 0),
    };
    const missing = settled.flatMap((one) => one.missing);
    await mkdir(join(recordPath, '..'), { recursive: true });
    await writeFile(
      recordPath,
      `${JSON.stringify({
        started: startedAt.toISOString(),
        finished: finishedAt.toISOString(),
        duration_ms: Math.round(finishedAt.getTime() - startedAt.getTime()),
        host: hostLine(),
        argv: [...argv],
        store: options.keep ? root : `${root} (removed at the end of the run)`,
        counts,
        scope: 'Synthetic observations only. Quiesced erasure does not require coordinated erasure. Missing legs remain NOT BUILT; privacy and operations approval of a custody offer is separate.',
        warnings,
        legs: settled,
        missing,
      }, null, 2)}\n`,
      'utf8',
    );
    say(counts.failed === 0 ? `verdict: every leg reported what the code did (${String(counts.exercised)} exercised, ${String(counts.not_built)} not built)` : `verdict: ${String(counts.failed)} leg(s) did not report as pinned`);
    say(`record: ${recordPath}`);
    verdict = counts.failed === 0 ? 0 : 1;
  } finally {
    if (!options.keep) {
      // A handle the platform has not finished closing answers EBUSY or EPERM for a moment and then lets go,
      // so the hand-back asks a few times before the run calls the store stranded. What is not waited out is
      // an accident this command owns rather than the host's: the record filed above states that the store
      // went, so a run that cannot make that true has filed evidence no one can re-take, and it says so on
      // stderr, restates it as the verdict, and refuses to report a clean run.
      let fault: unknown = null;
      for (let attempt = 1; ; attempt += 1) {
        try {
          rmSync(root, { recursive: true, force: true });
          fault = null;
          break;
        } catch (error) {
          fault = error;
          if (attempt >= RELEASE_ATTEMPTS) break;
          await wait(RELEASE_WAIT_MS);
        }
      }
      if (fault !== null) {
        verdict = 1;
        const code = typeof fault === 'object' && fault !== null && 'code' in fault ? `${String(fault.code)} ` : '';
        stranded = `${code}${fault instanceof Error ? fault.message : String(fault)}`;
      }
    }
  }
  if (stranded !== null) {
    // One line on the screen is what a reader of the run gets beside the exit status, which is what a caller
    // that reads neither has to go on. The path is named because the directory is still there.
    process.stderr.write(`store left on the volume: the run could not remove ${root}: ${stranded}\n`);
    say(`verdict: the store this run drew is still on the volume at ${root}, and the record filed above says it was removed, so this run is a failure whatever its legs reported`);
  }
  return verdict;
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    const text = error instanceof Error ? error.message : String(error);
    // A refusal arrives already written in this command's own voice, so it is
    // printed as it stands. Anything else is a failure nobody wrote a sentence
    // for, and its attribution and its frames are the evidence a reader needs.
    say(text.startsWith('drill: ') ? text : `drill: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`);
    process.exitCode = 1;
  },
);
