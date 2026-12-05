// A child opens the store so its index gains a whole block, then exits: a seal needs an opening, because no
// member of a reading writes an index at all. The seal arrives as a child so the handle is not held for the
// life of the run, and so that the claim it writes names a process that has exited by the time a reading
// follows. Nothing releases that claim at exit: it stays on the volume until a later opening takes the
// directory over and files the displaced claim at receipts.log.owner.stale.
// argv: <dir> <retentionJson> [keepIndex]
import { openFileReceiptStore } from '../../dist/store.js';

const [dir, retentionJson, keepIndex] = process.argv.slice(2);
const stated = JSON.parse(retentionJson);
const time = stated.source;
const retention = {
  maxAgeSeconds: stated.maxAgeSeconds ?? undefined,
  maxCount: stated.maxCount ?? undefined,
  time: { name: time.name, uncertaintySeconds: time.uncertaintySeconds, nowSeconds: () => time.instant },
};
try {
  await openFileReceiptStore({ dir, retention, sidecarIndex: keepIndex !== 'false' });
} catch (error) {
  process.stdout.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
}
process.exit(0);
