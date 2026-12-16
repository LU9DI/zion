# DHT provider scan budget (pre-registered criteria)

Gap: `DhtProviderDiscovery.findProviders` bounds unique results
(`maxProviders`) and wall time, but not work: an untrusted DHT answer
streaming endless invalid/duplicate entries is consumed until the
timeout, a single entry whose `id`/`multiaddrs[].toString()` throws
aborts the whole lookup, one provider's `multiaddrs` array is mapped
in full before slicing, and early exit (result cap) never calls the
iterator's `return()`.

Scope: unit-proven, DHT stays opt-in/untrusted-hint, no public
bootstrap/relay, mTLS untouched, normal answers unchanged.

Criteria registered before implementation
(test: `test/dht-provider-scan-budget.test.js`):

1. Scanned entries are capped at `maxProviders * 16`; on hitting the
   cap the valid providers found so far are returned (no timeout
   wait) and the iterator's `return()` is called. Same cleanup when
   the result cap stops the scan early.
2. Entries whose peer-id or multiaddr conversion throws are skipped;
   later valid providers are still returned.
3. At most 64 multiaddrs per provider are examined (conversion of
   entries beyond that never runs); at most 16 valid unique kept,
   as before.
4. Existing DHT suite passes unmodified.
