// Holder process for chaos-durability-loopback.test.js: real process with
// own identity, opaque store, storage service and revocation registry.
// argv: <storeRoot> <revokerPublicKeyPemFile>. Prints one READY JSON line.
import { readFile } from 'node:fs/promises';
import { createNodeIdentity } from '../../src/peer-security.js';
import { PeerTransport } from '../../src/peer-transport.js';
import { OpaqueReplicaStore, PeerStorageService } from '../../src/peer-storage-service.js';
import { ContentRevocationRegistry, handleContentRevocationFrame }
  from '../../src/content-safety.js';

const [root, pemFile] = process.argv.slice(2);
const pem = await readFile(pemFile, 'utf8');
const identity = createNodeIdentity();
const store = new OpaqueReplicaStore(root,
  { maxChunkBytes: 64 * 1024, maxStorageBytes: 64 * 1024 });
await store.init();
const registry = new ContentRevocationRegistry({ trustedRevokerPublicKeyPems: [pem] });
const svc = new PeerStorageService({ identity, store, maxChunkBytes: 64 * 1024,
  partBytes: 16 * 1024, revocationRegistry: registry });
let transport;
transport = new PeerTransport({ identity, allowContentRevocation: true,
  onMessage: async (m, socket) => {
    if (m.payload.type === 'CONTENT_REVOCATION') {
      const r = handleContentRevocationFrame(registry, m.payload);
      process.stdout.write(`REVOCATION ${JSON.stringify(r)}\n`);
      return;
    }
    await svc.handle(m, socket, transport);
  } });
const addr = await transport.listen();
process.stdout.write(`READY ${JSON.stringify(
  { pid: process.pid, nodeId: identity.nodeId, port: addr.port })}\n`);
