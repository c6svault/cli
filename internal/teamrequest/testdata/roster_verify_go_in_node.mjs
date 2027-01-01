// PUBLIC SYNTHETIC qualification only. Imports the separately frozen core oracle.
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
const [core, input] = process.argv.slice(2);
assert(core && input, 'usage: node roster_verify_go_in_node.mjs CORE_CHECKOUT GO_OUTPUT_JSON');
const hashes = {
  'manager-roster-v1.mjs':'9959fc2a0a08b7ca5a3c457759fa889d3ccede6c235e0edf754e68fe63d43334',
  'team-request-v1.mjs':'e35e5aa3a3afa846d0e1df46b740cf94d33ef0afc5a9d661ef24e10196e3778e',
  'team-user-grant-v1.mjs':'773a3900cee8f09acad8e0a6f3df402e6983e11452543bc9bd7ed97f6f28c1de',
};
for (const [file, expected] of Object.entries(hashes)) {
  assert.equal(createHash('sha256').update(fs.readFileSync(path.join(core,'protocol/lib',file))).digest('hex'),expected,'unfrozen oracle dependency');
}
const w = await import(pathToFileURL(path.resolve(core,'protocol/lib/manager-roster-v1.mjs')));
const f = JSON.parse(fs.readFileSync(input));
const b = x => Buffer.from(x,'hex');
const bundle = {head:b(f.headBytes),headSignature:b(f.headSignature),companion:b(f.companionBytes),grantorSignature:b(f.grantorSignature),receiverSignature:b(f.receiverSignature),receipt:b(f.receiptBytes)};
const expected = {head:f.head,companion:f.companion,currentReceiver:f.companion.receiver,currentGrantor:f.companion.grantor,receipt:f.receipt};
assert.deepEqual(w.encodeHead(f.head),bundle.head);
assert.deepEqual(w.encodeCompanion(f.companion),bundle.companion);
assert.deepEqual(w.encodeReceipt(f.receipt),bundle.receipt);
w.verifyInitialAdmission(bundle,expected);
const bs = f.transitions.map(v=>({head:b(v.bytes),signature:b(v.signature),receipt:b(v.receiptBytes)}));
const es = f.transitions.map(v=>({head:v.head,authorAtCommit:v.head.author,receipt:v.receipt}));
for(const [i,v] of f.transitions.entries()) {
  assert.deepEqual(w.encodeHead(v.head),bs[i].head);
  assert.deepEqual(w.encodeReceipt(v.receipt),bs[i].receipt);
}
assert.equal(w.verifyChain(bundle.head,bs,es).length,32);
console.log('PASS: frozen Node codec accepts exact Go-generated H/C/R, all three signatures, explicit upgrade and 32 successors.');
