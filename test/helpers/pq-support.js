// PQ test gating for runtimes without native ML-KEM-768 / ML-DSA-65
// (CI validate.yml runs Node 20; PQ needs Node/OpenSSL with PQC).
// PQ tests skip cleanly there instead of failing; the fail-closed
// opt-in assertions (require*Support probe + coded error) always run,
// and classical/safety tests are never gated by this helper.
// ZION_TEST_FORCE_PQ_UNSUPPORTED=1 forces the skip path on a capable
// runtime so the Node-20 behaviour is reproducible locally; it only
// ever adds skips, never removes them.
import { isHybridKemSupported } from '../../src/file-key-sharing.js';
import { isMlDsaSupported } from '../../src/peer-security.js';

export const mlKemSupported = isHybridKemSupported();
export const mlDsaSupported = isMlDsaSupported();
const forced = process.env.ZION_TEST_FORCE_PQ_UNSUPPORTED === '1';
const reason = alg =>
  `runtime without native ${alg} (e.g. Node 20 CI); PQ opt-in fail-closed asserted separately`;
export const skipWithoutMlKem = (!mlKemSupported || forced)
  ? { skip: reason('ML-KEM-768') } : {};
export const skipWithoutMlDsa = (!mlDsaSupported || forced)
  ? { skip: reason('ML-DSA-65') } : {};
export const skipWithoutPq = (!mlKemSupported || !mlDsaSupported || forced)
  ? { skip: reason('ML-KEM-768/ML-DSA-65') } : {};
