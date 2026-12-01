/**
 * The pairing rule, read off the index rather than off the working directory.
 *
 * `node gateway/scripts/inventory-pairing-check.mjs [repo-dir]`, or `pnpm -C gateway check:inventory-pairing`.
 * The repository defaults to the checkout this file sits in, so a hook installed by
 * `git config core.hooksPath .githooks` needs no argument.
 *
 * A name that shipped code reads as a default, or reads out of the environment, has a row in
 * `docs/configured-values.md`: that is what `gateway/test/configured-values.test.ts` holds, and it is the
 * reason the document cannot drift from the code. The test reads the files in front of it, so a commit that
 * introduces a name and leaves its row in an uncommitted document passes every gate the author runs and is red
 * for everyone who checks that commit out afterwards. This script answers the narrower question the commit
 * actually poses: of the names this index *adds*, which are not named by the document this index carries.
 *
 * It is not a second implementation of the inventory rules. It reads no source tree, resolves no defaulting
 * position and recomputes no count: the test remains the authority on the whole surface, and this is the
 * pairing check that runs while the repair is still typing a sentence rather than rewriting a history.
 */
import { execFileSync } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const flags = process.argv.slice(2);
const commitAt = flags.indexOf('--commit');
const commit = commitAt === -1 ? null : flags[commitAt + 1];
if (commitAt !== -1 && commit === undefined) {
  console.error('usage: node gateway/scripts/inventory-pairing-check.mjs [repo-dir] [--commit <sha>]');
  process.exit(2);
}
const here = dirname(fileURLToPath(import.meta.url));
const positional = [];
for (let i = 0; i < flags.length; i += 1) {
  if (flags[i] === '--commit') {
    i += 1;
    continue;
  }
  positional.push(flags[i]);
}
const repo = realpathSync(positional[0] ?? join(here, '..', '..'));
const subject = commit === null ? 'the index' : `commit ${commit.slice(0, 7)}`;

function git(...args) {
  return execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
}

/** The lines this change adds, under the paths that can introduce a name the operator has to be told about. */
function addedLines() {
  const diff = commit === null
    ? git('diff', '--cached', '-U0', '--', 'gateway/src', 'enclave')
    : git('show', '--format=', '-U0', commit, '--', 'gateway/src', 'enclave');
  const lines = [];
  for (const line of diff.split('\n')) {
    if (line.startsWith('+') && !line.startsWith('+++')) lines.push(line.slice(1));
  }
  return lines;
}

/**
 * Is this constant a default a deployment could have named? The inventory's own rule is that a shipped default is a
 * value the code reaches when the operator said nothing, which is what a `??` reads. A constant returned from a
 * branch or stored in a payload is not one: `RETRY_AFTER_FLOOR_SECONDS` is the shape the residency commit added and
 * the inventory test passes on, because nothing asks the operator for it. The question is answered against the tree
 * this change carries, not the working directory, so an index check and a commit check see the same thing.
 */
function usedAsDefault(name) {
  // Two stages, because POSIX ERE has no word boundary that behaves. The first asks git for the lines that take any
  // default at all, which is a cheap filter over the tree this change carries rather than the working directory. The
  // second decides, in JavaScript, whether this name is the one being defaulted: without it `RETRY_AFTER_FLOOR` would
  // be counted from a line that reads `?? RETRY_AFTER_FLOOR_SECONDS`.
  const lines = [];
  const probe = commit === null
    ? ['grep', '--cached', '-n', '-E', '\\?\\?', '--', 'gateway/src', 'enclave']
    : ['grep', '-n', '-E', '\\?\\?', commit, '--', 'gateway/src', 'enclave'];
  try {
    lines.push(...git(...probe).split('\n'));
  } catch (err) {
    if (err?.status === 1) return false;
    throw new Error(`cannot ask where defaults are taken: ${String(err?.stderr ?? err).trim()}`);
  }
  const asJS = new RegExp(`(?:\\?\\?\\s*${name}\\b|\\b${name}\\s*\\?\\?)`, 'u');
  return lines.some((line) => asJS.test(line));
}

/**
 * Names of the inventoried class, kept to what a single added line can show on its own.
 *
 * Three shapes count, and they are the three the inventory lists: a constant written as a default, or named after
 * `??` where a default is taken; an environment variable read by name; and an `ASHAVERI_*` name a line places where
 * a process reads one, which covers the quoted form in TypeScript and the shell substitution in `enclave`.
 *
 * A name that merely appears is not counted. The first draft matched every `const` in capitals and every
 * `ASHAVERI_` token, and run over the merged residency range it refused commit fe09b04 for
 * RETRY_AFTER_FLOOR_SECONDS, a constant the inventory test does not collect because no defaulting position reads it,
 * and for ASHAVERI_RESIDENT_BODY_RELEASE_UNDERFLOWS, which is an error code in a refusal payload rather than a
 * setting an operator states. A guard that refuses those is not strict, it is wrong, and it trains its reader to
 * reach for --no-verify. The witness is two-sided and printed in the commit note: green over every commit of the
 * merged range, red on a name added without its row.
 */
function namesIntroduced(lines) {
  const found = new Set();
  const declaredNames = new Set();
  for (const raw of lines) {
    const line = raw.trimStart();
    if (/^(?:\*|\/\/|\/\*)/u.test(line)) continue;
    const declared = /^(?:export )?const ([A-Z][A-Z0-9_]{2,})\s*=/u.exec(line);
    if (declared?.[1] !== undefined) declaredNames.add(declared[1]);
    for (const used of line.matchAll(/(?:\?\?|default(?:Value)?\s*\(\s*)([A-Z][A-Z0-9_]{2,})/gu)) {
      found.add(used[1]);
    }
    for (const read of line.matchAll(/process\.env\s*[.[]\s*['"]?([A-Z][A-Z0-9_]+)['"]?/gu)) {
      found.add(read[1]);
    }
    for (const quoted of line.matchAll(/['"](ASHAVERI_[A-Z0-9_]+)['"]/gu)) {
      if (/process\.env|env\.|ENV|(?:const|let)\s+\w+\s*=/u.test(line)) found.add(quoted[1]);
    }
    for (const substituted of line.matchAll(/\$\{[A-Za-z_]\w*(?::?-)?(ASHAVERI_[A-Z0-9_]+)/gu)) {
      found.add(substituted[1]);
    }
  }
  return new Set([...found, ...[...declaredNames].filter(usedAsDefault)]);
}

/** The names the document this change carries lists as rows: the index's, or a named commit's. */
function namesCarriedDocument() {
  let text;
  try {
    text = commit === null ? git('show', ':docs/configured-values.md') : git('show', `${commit}:docs/configured-values.md`);
  } catch {
    return undefined;
  }
  const found = new Set();
  for (const line of text.split('\n')) {
    const row = /^\|\s*`([A-Z][A-Z0-9_]+)`\s*\|/u.exec(line);
    if (row?.[1] !== undefined) found.add(row[1]);
  }
  return found;
}

const names = namesIntroduced(addedLines());
if (names.size === 0) {
  console.log(`clear: ${subject} introduces no inventoried name`);
  process.exit(0);
}

const rows = namesCarriedDocument();
if (rows === undefined) {
  console.error(
    `refused: ${subject} introduces ${names.size} inventoried name(s) and carries no ` +
      'docs/configured-values.md to check them against',
  );
  process.exit(1);
}

const missing = [...names].filter((name) => !rows.has(name));
if (missing.length > 0) {
  console.error(
    `refused: ${String(missing.length)} name(s) ${subject} adds are read by shipped code and have no row in ` +
      'the inventory that ships with them: ' +
      missing.map((name) => `\`${name}\``).join(', ') +
      '. Add the row in the same commit: the inventory test reads the tree a commit carries, so a row left in ' +
      'a working document makes this commit red for anyone who checks it out.',
  );
  process.exit(1);
}
console.log(`clear: every one of the ${String(names.size)} inventoried name(s) ${subject} adds has its row`);
