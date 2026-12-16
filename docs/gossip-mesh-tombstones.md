# GossipMesh tombstones (opt-in)

`revokedNodeIds` (array snapshot or live Set, <=4096 SHA-256 ids) and
`revokePeer(nodeId)` mirror PeerTransport: tombstone wins over
`authorizePeer` (even exact-true) and over an existing slot. Revoking
detaches the peer immediately; attach, inbound sender, inbound event
origin, publish and queued-forward delivery to/from a tombstoned id are
refused (`not-admitted`, event unmarked). Own identity in the initial
set is a construction error. Default off: no set = previous behavior.
No bootstrap/mTLS/governance decision implied.
