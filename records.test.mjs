// The record helpers, over a fake facade.   node client-lib/records.test.mjs
import { listRecords, nextNumbered, tombstone, stamp, newId, isDeleted, isSealed, READS_AT_ONCE } from './records.mjs';
let failures = 0; const check = (c, m) => c ? console.log('  ok  : ' + m) : (console.log('  FAIL: ' + m), failures++);
const files = { 'post-1.json': { id: 1, from: '0xa', timestamp: 1 }, 'post-2.json': { id: 2, from: '0xb', timestamp: 2, _deleted: true }, 'post-10.json': { id: 10 }, 'entry-ab.json': { id: 'ab' }, 'post-3.json': 'broken' };
const storage = { list: async () => Object.keys(files).map((path) => ({ path })), readJSON: async (p) => { if (files[p] === 'broken') throw new Error('bad'); return files[p] ?? null; } };
const RE = /^post-(\d+)\.json$/;
const live = await listRecords(storage, RE);
check(live.map((r) => r.record.id).sort((a, b) => a - b).join(',') === '1,10', 'listRecords: matches the name, drops the tombstone, skips the unreadable');
check(live.find((r) => r.record.id === 10).match[1] === '10', 'listRecords: the match is handed back');
check(nextNumbered(await storage.list(), RE) === 11, 'nextNumbered: max + 1 across the series');
check(nextNumbered([], RE) === 1, 'nextNumbered: an empty series starts at 1');
const t = tombstone({ id: 7, from: '0xa', timestamp: 9, iv: 'x', ciphertext: 'y' }, '0xme');
check(t.id === 7 && t.from === '0xa' && t.timestamp === 9 && t._deleted === true && t._deletedBy === '0xme' && !('iv' in t) && isDeleted(t), 'tombstone: identity kept, content gone, marker set');
const s = stamp({ a: 1 }, '0xme');
check(s.a === 1 && s._modifiedBy === '0xme' && Number.isInteger(s._modified), 'stamp: modified now, by');
check(/^[0-9a-f]{24}$/.test(newId()) && newId() !== newId(), 'newId: 24 hex, unique');
check(isSealed({ iv: 'a', ciphertext: 'b' }) && !isSealed({ text: 'x' }), 'isSealed is sealed.mjs\'s');
// A folder of thousands is read a few at a time, in listing order.
{
  const N = 500; let inFlight = 0, peak = 0;
  const many = { list: async () => Array.from({ length: N }, (_, i) => ({ path: `post-${i}.json` })),
    readJSON: async (p) => { inFlight++; peak = Math.max(peak, inFlight); await new Promise((r) => setTimeout(r, 1)); inFlight--;
      const i = +p.match(/\d+/)[0]; if (i % 7 === 0) throw new Error('bad'); return i % 5 === 0 ? { id: i, _deleted: true } : { id: i }; } };
  const got = await listRecords(many, RE);
  const want = Array.from({ length: N }, (_, i) => i).filter((i) => i % 7 && i % 5);
  check(peak <= READS_AT_ONCE, `listRecords: at most ${READS_AT_ONCE} reads in flight (peak ${peak})`);
  check(got.map((r) => r.record.id).join() === want.join(), 'listRecords: listing order kept; unreadable skipped, tombstones dropped');
  check((await listRecords({ list: async () => [], readJSON: async () => null }, RE)).length === 0, 'listRecords: an empty folder is an empty list');
}
console.log(failures ? `RECORDS FAIL — ${failures}` : 'RECORDS PASS'); process.exit(failures ? 1 : 0);
