// DsGroup's key-history transport.
//
//   INJECTED   a group handed its own transport (a host's in-process relay) reaches the
//              store only through it — fetch is never called
//   FAILED     a history read that fails is a failure, never "no history": the relay
//              answers 200 with a list, so any other status is a refusal, a chain that
//              did not answer, or a relay error
//   EMPTY      a history that really is empty still says so
//   HTTP       httpDs keeps the wire: 404 commit → null, failures carry their status
//
//   node client-lib/ds-group.transport.test.mjs
import { ethers } from 'ethers';
globalThis.ethers = ethers; globalThis.window ??= globalThis;
import { DsGroup, httpDs } from './ds-group.mjs';
import { cryptoStack, privFromSecret, pubFromPriv } from './treekem-kdf.mjs';
import { sealedKeys } from './sealed.mjs';
import * as cipher from './cipher.mjs';
import { botSigner, credOf, anyoneMayCommit } from './ds-test-kit.mjs';

let failures = 0; const check = (c, m) => c ? console.log('  ok  : ' + m) : (console.log('  FAIL: ' + m), failures++);
const stack = cryptoStack();
const kp = () => { const b = new Uint8Array(32); crypto.getRandomValues(b); const priv = privFromSecret(b); const pub = pubFromPriv(priv); return { priv, pub, addr: ethers.utils.computeAddress(pub).toLowerCase() }; };
// Synthetic coordinates — no real identity or session.
const CONTRACT = ethers.utils.getAddress('0x' + 'a1'.repeat(20)), SESSION = ethers.utils.getAddress('0x' + 'b2'.repeat(20));

// The store, in memory, behind the transport interface: what a host's in-process relay is.
function memoryDs() {
  const log = [];
  return {
    calls: 0,
    async head() { this.calls++; return { epoch: log.length, head: log.length ? `h${log.length}` : null }; },
    async log(since = 0) { this.calls++; return log.map((e, i) => ({ epoch: i + 1, cred: e.cred })).filter((e) => e.epoch > since); },
    async commit(epoch) { this.calls++; return log[epoch - 1]?.raw ?? null; },
    async append({ body, auth, baseEpoch }) {
      this.calls++;
      if (baseEpoch !== log.length) return { conflict: true, current: log.length };
      log.push({ raw: body, cred: credOf(auth) });
      return { ok: true, epoch: log.length, hash: `h${log.length}` };
    },
  };
}
const groupOn = (ds, k) => new DsGroup({ chain: anyoneMayCommit, contract: CONTRACT, session: SESSION, address: k.addr, rivetPriv: k.priv, rivetPub: k.pub,
  sign: botSigner(k.priv, CONTRACT), stack, capacity: 8, ds });

const realFetch = globalThis.fetch;
globalThis.fetch = async () => { throw new Error('fetch must not be called'); };

console.log('\n[injected] a group handed its transport never fetches');
const ds = memoryDs();
const A = kp(), B = kp();
const gA = groupOn(ds, A); await gA.create();
await gA.addMember(B.addr, B.pub);
const sealed = await sealedKeys(gA, cipher).seal('through the transport');
const gB = groupOn(ds, B); await gB.load();
check(ds.calls > 0, 'every read and commit went through the injected transport');
check((await sealedKeys(gB, cipher).open(sealed)).text === 'through the transport', 'a member seated through it opens what the founder sealed');

console.log('\n[failed] a history read that fails is a failure');
const refused = { ...memoryDs(), async log() { throw Object.assign(new Error('DS log → 403 (forbidden)'), { status: 403, code: 'DS_READ_FAILED' }); } };
let err = null; try { await groupOn(refused, kp()).load(); } catch (e) { err = e; }
check(err?.code === 'DS_READ_FAILED' && err.status === 403, `a refused read surfaces as itself (${err?.message})`);
check(!/no group commits/.test(err?.message || ''), 'it is never reported as "no group commits to load"');

console.log('\n[empty] a history that is really empty says so');
err = null; try { await groupOn(memoryDs(), kp()).load(); } catch (e) { err = e; }
check(/no group commits to load/.test(err?.message || ''), 'an empty log (200, []) is still "no group commits"');

console.log('\n[http] httpDs keeps the wire');
const answers = { '/log?since=0': { ok: false, status: 503, body: { error: 'could not read the chain' } }, '/head': { ok: false, status: 403, body: { error: 'forbidden' } }, '/commit/7': { ok: false, status: 404 } };
const fake = async (url) => { const a = answers[url.slice(url.indexOf(SESSION) + SESSION.length)]; return { ok: a.ok, status: a.status, json: async () => a.body || {} }; };
const http = httpDs({ relayUrl: 'https://host.example/', contract: CONTRACT, session: SESSION, fetchImpl: fake });
err = null; try { await http.log(0); } catch (e) { err = e; }
check(err?.status === 503 && /DS log → 503 \(could not read the chain\)/.test(err.message), 'a 503 log is an error with its status and reason, not []');
err = null; try { await http.head(); } catch (e) { err = e; }
check(err?.status === 403 && err.code === 'DS_READ_FAILED', 'a 403 head is an error with its status');
check(await http.commit(7) === null, 'a 404 commit is null (no such epoch), as before');

globalThis.fetch = realFetch;
console.log('\n' + (failures ? `TRANSPORT FAIL — ${failures}` : 'TRANSPORT PASS'));
process.exit(failures ? 1 : 0);
