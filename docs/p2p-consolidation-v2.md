# P2P consolidation record (v2)

This document records how each consolidation item from the P2P integration report
(`quDAG_V2.md` §5) was resolved by the wbpxre-messenger harvest. Every item is
either **wired**, **deprecated**, or **out of scope**, with the reason.

## 1. Networking in the release gate — wired

`scripts/validate-v2.sh --targeted` now runs:

- `run_logged network cargo test --locked -p qudag-network`
- `run_logged network-clippy cargo clippy --locked -p qudag-network --all-targets -- -D warnings`

Networking is therefore qualified by the same gate as crypto, MCP, DAG and
federation, instead of being excluded from it.

## 2. `NetworkManager` dead dial path — deprecated

`NetworkManager` (`core/network/src/lib.rs`) never started a swarm and
`connect_peer` only derived a PeerId from a string and checked reputation; it
never dialed. It is now marked:

```rust
#[deprecated(note = "use P2PNode/P2PHandle; this manager never starts a swarm or dials")]
```

The replacement is `P2PNode` / `P2PHandle`; `P2PHandle::dial` is the real dial
path, and bootstrap / `--peer` multiaddrs are explicitly dialed at startup
(`P2PNode::start`). CLI call sites were moved onto the supported path.

## 3. Two RPC layers — out of scope

`core/protocol` carries an authenticated `RpcServer` (`with_auth`) and a
placeholder RPC path used by `node_runner`. Consolidating them is
protocol-layer work, not part of the P2P harvest; the authenticated `RpcServer`
is untouched by this work and remains the only authenticated RPC surface. This
item stays open and is tracked here so it is not silently forgotten.

## 4. Discovery surfaces and `.dark` surfaces — wired + deprecated

Discovery: the kademlia behaviour inside `P2PNode` is **the** production
discovery surface (it also carries the `.dark` records and the relay
multiaddrs). The two parallel abstractions are deprecated, not deleted, because
examples and tests still use them:

- `KademliaDHT` (`core/network/src/kademlia.rs`) —
  `#[deprecated(note = "not wired to the live swarm; kept for examples/tests only — see docs/p2p-consolidation-v2.md")]`
- `KademliaPeerDiscovery` (`core/network/src/discovery.rs`) — same note.

`.dark`: `DarkResolver` + `DhtClient` (`P2PDhtAdapter`) is the single `.dark`
surface. Records are validated at the DHT store (`ValidatingRecordStore`),
signed with ML-DSA, TTL-checked, and ownership is enforced on insert and on
removal through owner-signed tombstones. The unused Cloudflare DNS-over-HTTPS
`.dark` path is out of scope (never referenced by `P2PNode`).

## 5. `SecureTransport` (TLS 1.3 / QUIC) swarm hook — out of scope

`SecureTransport` is not wired into the swarm; the swarm uses noise + yamux
today. Wiring TLS/QUIC is a separate transport feature, so it is out of scope
here. The dangling commented-out `P2PNode` field/import in
`core/network/src/transport.rs` was **removed** so no security-relevant hook is
left commented out and misleading.

## rocksdb / libz-sys: advisory cleared; GCC-16 build gap for the rocksdb feature

`RUSTSEC-2026-0544` (libz-sys < 1.1.33) is **cleared**: `Cargo.lock` now pins
libz-sys 1.1.33 (measured `cargo update -p libz-sys --precise 1.1.33`;
`rocksdb` 0.22.0 and `librocksdb-sys` 0.16.0+8.10.0 unchanged), and the
`RUSTSEC-2026-0544` ignore has been removed from `.cargo/audit.toml` and
`deny.toml`.

The optional `rocksdb` feature of `qudag-protocol` (`rocksdb =
["dep:rocksdb"]`, off by default) still cannot be built on this box. The
failure is inside `librocksdb-sys`'s bundled RocksDB 8.10 C++ tree, not in
`libz-sys` (which compiles fine at 1.1.33): with GCC 16.2.1,
`cargo build -p qudag-protocol --features rocksdb` fails after 6m27s because
the bundled RocksDB 8.10 headers omit `#include <cstdint>`:

```text
warning: librocksdb-sys@0.16.0+8.10.0: rocksdb/db/blob/blob_file_meta.h:28:7: error: 'uint64_t' not declared
warning: librocksdb-sys@0.16.0+8.10.0: 28 | uint64_t blob_file_number, uint64_t total_blob_count,
warning: librocksdb-sys@0.16.0+8.10.0: | ^~~~~~~~
warning: librocksdb-sys@0.16.0+8.10.0: rocksdb/db/blob/blob_file_meta.h:15:1: note: 'uint64_t' defined in '<cstdint>'; probably fixable by '#include <cstdint>'
```

GCC 16's libstdc++ no longer provides the transitive `<cstdint>` include the
bundled headers rely on. This is a pre-existing local toolchain limitation,
independent of the advisory (the feature build fails identically with libz-sys
1.1.31) and does not affect CI runners with older GCC. Revisit when
`librocksdb-sys` ships a newer RocksDB.

## Relay topology note

There are no dedicated relay nodes and no relay role flag. Every node runs a
relay-service swarm on its own thread and port (`--relay-port`, default 8001)
with a persisted identity (`<data-dir>/relay_keypair.bin`, mode 0600). The
node's own P2P identity is persisted at `<data-dir>/node_keypair.bin` (mode
0600) the same way, so the node's PeerId is stable across restarts; the
attach-mode client behind `address register`/`resolve` is deliberately
ephemeral (no data dir configured). `relay::Status::Enable` plus an
explicit external address make the relay advertisement real; the client swarm
publishes its own relay multiaddr into the DHT so peers can find relays without
a privileged relay set.

## Known limitations (documented, not fixed here)

- `.dark` removal writes an owner-signed tombstone for the domain record, but
  the per-PeerId index record is removed only locally: libp2p-kad's
  `remove_record` does not propagate, so remote replicas keep the index until
  its TTL expires. With the node's PeerId now stable (persisted at
  `<data-dir>/node_keypair.bin`), a node re-registers its own index record on
  every start — the residual limitation is that the OLD index record of a
  rotated identity (one created before the keypair existed) persists until its
  TTL expires. A future peer-index TTL republish (or an index tombstone) is the
  follow-up.
- The relay service advertises `RelaySwarmConfig::advertise_host` (CLI
  `--advertise-host`, default `127.0.0.1`). Set it to the node's reachable
  address for LAN/WAN deployments; the default is only correct for local
  testnets.
- Bootstrap responses are ML-DSA-signed, pinned-key verified and rejected when
  stale (age > `ttl_seconds`) or future-dated. TLS is still optional; the
  signature is the trust anchor.
- Inbound provider records (kad `AddProvider`) are per-peer rate-limited and
  stored through the same limiter as inbound records (serving restored), but
  their content remains unvalidated — `ValidatingRecordStore::add_provider`
  is a passthrough (`validating_store.rs` ~:219-225). Content validation of
  provider records is a known limitation, not a bug to silently fix here.

## pqcrypto → RustCrypto ml-dsa / ml-kem migration

**Why.** `pqcrypto-mldsa 0.1.2` accepts non-conforming ML-DSA signatures
(RUSTSEC-2026-0586) and `pqcrypto-mlkem 0.1.1` lacks the FIPS 203 input
checks (RUSTSEC-2026-0585); neither crate has a fixed release. Upstream
PQClean is archived, so the maintained path is the RustCrypto `ml-dsa`
(FIPS 204) and `ml-kem` (FIPS 203) crates. The unmaintained advisories that
track the same crates — RUSTSEC-2026-0161 (pqcrypto-mlkem),
RUSTSEC-2026-0162 (pqcrypto-traits), RUSTSEC-2026-0163 (pqcrypto-internals),
RUSTSEC-2026-0166 (pqcrypto-mldsa) — close with the same migration.

**Target crates and the code that moves.** The ML-KEM and ML-DSA wrappers in
`core/crypto` sit directly on the pqcrypto backends and move onto RustCrypto:
`core/crypto/src/ml_kem/mod.rs` (`MlKem768`, wrapping `pqcrypto-mlkem`) and
`core/crypto/src/ml_dsa/mod.rs` (`MlDsa`, `MlDsaKeyPair`, `MlDsaPublicKey`,
wrapping `pqcrypto-mldsa`).

**KAT requirement.** Keys and signatures produced by the current pqcrypto
crates must still verify/decapsulate after the migration. Note that the
existing "NIST KAT" tests are zero-filled size placeholders —
`core/crypto/tests/nist_test_vectors.rs:106-127` ("Additional test vectors
would be loaded from NIST KAT files") — so the migration must replace them
with real NIST/RustCrypto known-answer vectors rather than reuse them.

**HQC decision point.** `pqcrypto-hqc` has no maintained Rust implementation
(RUSTSEC-2026-0168); HQC stays behind its feature until one exists or it is
dropped.

No dependency change is possible today (neither pqcrypto crate has a fixed
release); the ignores in `.cargo/audit.toml` and `deny.toml` remain until the
migration lands.
