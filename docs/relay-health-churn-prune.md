# Relay health churn prune

`createRelayHealth` (src/relay-selection.js) bounded its map at
`maxEntries` but never expired entries: under relay churn, dead
identities filled the tracker permanently and every later relay's
health record was refused (`record` returned false), silently losing
cooldown demotion in failover ranking.

Fix: entries are kept least-recently-recorded first. When full and a
new relay arrives, a capped scan (64 entries) from the LRU end prunes
only entries whose cooldown has expired **and** that have been idle
for at least `maxCooldownMs`. Live cooldowns are never evicted, so a
flood of fresh identities cannot wash out a failing relay's demotion;
the scan cap bounds per-record CPU under churn. Broken-clock records
still mutate nothing.

Measured by the regression test in
`test/relay-e2e-selection.test.js` ("relay health churn"): full of
live/recent state refuses newcomers with zero evictions; after
cooldown expiry + `maxCooldownMs` idle the new relay is tracked with
size still bounded; a live cooldown at the LRU front survives while
dead entries behind it prune. Local/loopback evidence only; no public
relay, host, CA or cost involved.

CI note: validate failed once on 1f04ee6 with other checks green; re-running to distinguish flake from regression.
