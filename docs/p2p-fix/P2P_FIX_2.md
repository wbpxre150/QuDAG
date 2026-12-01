# P2P hardening — second follow-up: everything still left

Status of branch `feat/p2p-harvest-v2` (HEAD `b7382b0`, 20 commits): the A–J
register from `P2P_FIX.md` is closed and green — `cargo test -p qudag-network`
**286 passed / 0 failed / 2 ignored**, `cargo clippy … -D warnings` exit 0,
`cargo audit --deny warnings` exit 0, `scripts/validate-v2.sh --targeted` exit 0,
and exit criteria 26–36 each verified by a fresh tester.

This document covers **only what is still open**: the residual risk we accepted,
the gaps the corrective review declined, and the defects the explorer/triage pass
found that were out of scope for the harvest. Line numbers are as of `b7382b0`.

---

## 1. Issue register

| id | sev | issue | evidence | why it matters |
|---|---|---|---|---|
| K1 | P1 | Audit is green by **documented exception**, not by patching. Three of the six vulnerability advisories have fixes reachable at lockfile level. | `.cargo/audit.toml` + `deny.toml` ignores for `RUSTSEC-2026-0592` (url 2.5.8 → 2.5.9), `RUSTSEC-2026-0538` (quinn-udp 0.5.15 → 0.5.16), `RUSTSEC-2026-0620` (curve25519-dalek 5.0.0 → 5.1.0) | `url` is reached from `hickory-proto`, `libp2p-websocket`, `multiaddr` and `qudag-mcp`; the fix is a lockfile-level bump. Leaving it ignored is a standing stack-overflow DoS on nested `blob:` URLs. |
| K2 | P1 | `curve25519-dalek` **4.1.3** is still below the fix and needs a **major crypto-stack bump**. | `Cargo.lock:1025-1028` (4.1.3) pulled by `ed25519-dalek 2.2.0`, `x25519-dalek 2.0.1`, `snow 0.10.0`, `qudag-crypto`, `qudag-network`; `Cargo.lock:1041-1044` (5.0.0) pulled by `ed25519-dalek 3.0.0`, `x25519-dalek 3.0.0` | Two copies are locked. Clearing 4.1.3 means moving `ed25519-dalek`/`x25519-dalek` to 3.x and `snow` off 0.10 — a signature/Noise-format risk that must be proven byte-compatible with existing `.dark` records. |
| K3 | P2 | `libz-sys 1.1.31` (heap overflow, fixed 1.1.33) arrives through **`librocksdb-sys 0.16.0`**. | `Cargo.lock:2948-2951`; dependents scan shows `librocksdb-sys` | Not a lockfile tweak: it needs a rocksdb-sys bump and a very heavy rebuild. Deliberately deferred, not forgotten. |
| K4 | P2 | `pqcrypto-mldsa 0.1.2` (non-conforming ML-DSA signatures accepted) and `pqcrypto-mlkem 0.1.1` (no FIPS 203 input checks) have **no fixed release**. | `cargo tree -i pqcrypto-mldsa` → `qudag-crypto`; `pqcrypto-mlkem` → `qudag-crypto` dev-deps | These are the actual PQ primitives. The only real fix is the RustCrypto `ml-dsa`/`ml-kem` migration already tracked by the unmaintained advisories `RUSTSEC-2026-0161/0166`. |
| L | P1 | Publish still uses `kad::Quorum::One`. Durability is now proven by the **remote read-back**, but the put itself is satisfied by a single replica. | `core/network/src/p2p.rs:2421` `.put_record(record, kad::Quorum::One)` | The read-back catches "no replica accepted", but a put that lands on one replica and dies is still reported as registered until that replica leaves. Quorum should be configurable (default `Majority`) with the read-back kept as the second signal. |
| M | P1 | The node's own P2P identity is **ephemeral**: generated fresh on every start, never persisted. | `core/network/src/p2p.rs:864` `identity::Keypair::generate_ed25519()`; the data dir holds only `relay_keypair.bin` | The `.dark` per-PeerId index record is bound to a PeerId that changes on every restart. Consequence: replicas accumulate index records until TTL and a node can never reclaim or update its own index entry. This is the true cause of the documented "index persists until TTL" limitation — not just kad's local-only `remove_record`. |
| N | P2 | Relay sweep runs **only on the CREATE path**. A relay that stops receiving CREATEs never sweeps. | `core/network/src/onion/relay_handler.rs:272` is the only call site of `sweep_idle_circuits` | Circuits (and their per-circuit ML-KEM-derived keys) can outlive `max_idle`/`max_circuit_duration` indefinitely on a quiet node. |
| O | P2 | `touch_last_activity` is not bumped on the EXTEND/CREATED paths, so an actively-extending circuit can be swept as "idle". | `relay_handler.rs` `touch_last_activity` call sites vs the EXTEND handler | The idle sweep can kill a live circuit mid-construction; the duration cap is what saves it, which is backwards. |
| P | P2 | Provider records are limiter-gated but their **content is never validated**, and there is no per-key provider cap beyond the inner store's 1024. | `core/network/src/dht_validation/validating_store.rs:219-225` (`add_provider` passthrough); `p2p.rs` `AddProvider` arm | A peer can publish provider records for arbitrary keys with arbitrary addresses, poisoning `get_providers` results. Issue J was documented, not fixed. |
| Q | P2 | `DhtClient::get_remote` has a **default body that delegates to `get`**, i.e. a silent local-only fallback. | `core/network/src/dark_resolver.rs` trait `get_remote` | Any future `DhtClient` impl that forgets to override it silently loses the fail-real guarantee that criterion 27 exists to provide. |
| R | P2 | `deny.toml` (12 active ignores) and `.cargo/audit.toml` (17) have drifted: `RUSTSEC-2022-0054`, `-2024-0384`, `-2024-0436`, `-2025-0057`, `-2026-0163` are ignored only for `cargo audit`, and the "mirrored" comment has already been wrong once. | both files; only `.cargo/audit.toml` feeds `cargo audit`, `deny.toml [advisories]` is unused by CI (`security.yml` runs `check licenses bans`) | Two hand-maintained lists of security decisions will drift again; the next wrong comment will be believed. |
| S | P3 | Two new tests encode assumptions that can silently weaken: the flood test's budget/poll choreography, and the concurrency test's dependence on real parallelism. | `tests/dht_validation_tests.rs` `test_inbound_put_limiter_blocks_storage`; `tests/relay_service_tests.rs` `test_relay_admission_atomic_under_concurrency` | The concurrency test was mutation-verified once (disabling the late re-check makes it fail), but nothing keeps it honest on a loaded or single-core box. |
| T | P3 | Hygiene: `P2P_FIX.md`, `P2P_FIX_2.md`, `AGENTS.md` are untracked; the CLI help does not say `--peer` needs the **P2P-swarm** PeerId; the ephemeral node identity is undocumented; the plan's multi-name test commands need the filters after `--`. | `git status` shows three untracked files; `qudag address register --help`; criterion 29/30 command text | Every one of these cost a child a wrong turn during this harvest (the criterion-34 tester burned two attempts on the relay-swarm PeerId). |

Explicitly **not** in this plan (out of scope, per `docs/p2p-consolidation-v2.md`):
TLS 1.3 / QUIC transport hookup, RPC-layer consolidation, the deprecated
`NetworkManager` dial path, and the discovery-surface rework.

---

## 2. Staged plan

Four stages, in this order. Each ends green on the standard gates and commits once.
Stage A is the only one that can destabilise the crypto stack, so it goes first and
alone.

### Stage A — clear the dependency debt (K1, K2, K3, K4)

1. **Patchable-in-place advisories first** (K1): `cargo update -p url -p quinn-udp`
   (and `-p curve25519-dalek@5.0.0` if the resolver allows the 5.1.0 minor), then
   delete those three ignores from **both** `.cargo/audit.toml` and `deny.toml`.
   Prove with `cargo tree -i url` / `-i quinn-udp` / `-i curve25519-dalek` that the
   fixed versions are the only ones left in the graph.
2. **Crypto-stack major bump** (K2): move `ed25519-dalek`/`x25519-dalek` to 3.x and
   `snow` to the release that no longer pins `curve25519-dalek 4`. This is the risky
   step: add a **wire-compatibility test first** (fixed ML-DSA/ed25519 signature
   vector plus a `.dark` record serialized by the current code) so the bump is
   proven byte-compatible before it lands. Delete the `RUSTSEC-2026-0620` ignore only
   when `cargo tree -i curve25519-dalek` shows 5.1.x alone.
3. **rocksdb / libz-sys** (K3): attempt `librocksdb-sys` bump **in its own commit**,
   gated on a clean `cargo build --workspace`. If it does not build on this box
   (rocksdb C++ build, disk/time), revert that commit and keep the ignore with the
   reason updated to name `librocksdb-sys` and the measured blocker.
4. **pqcrypto** (K4): no code change is possible today. Fold it into the tracked
   RustCrypto `ml-dsa`/`ml-kem` migration: write the migration note (target crates,
   KAT requirement against current keys, HQC decision) into
   `docs/p2p-consolidation-v2.md`, and make the ignore reasons point at that section.

**Verification:** `cargo audit --deny warnings` exit 0 with a **shorter** ignore
list; `cargo test -p qudag-network` 0 failed; `cargo test -p qudag-crypto` 0 failed;
the new wire-compatibility test green; `cargo tree -i <crate>` output pasted into the
report for each cleared advisory.

### Stage B — make publish and identity honest (L, M, Q)

1. **Configurable put quorum** (L): add `NetworkConfig::dht_put_quorum` (default
   `Majority`) and use it at `p2p.rs:2421`. Keep the remote read-back as the second,
   independent signal — do not remove it. Document that `Quorum::One` is available
   for tests and for constrained peers.
2. **Persist the node identity** (M): write the node keypair to
   `<data-dir>/node_keypair.bin` with **exactly** the relay-key discipline
   (tmp + `sync_all` + `hard_link` create-if-absent + dir fsync, mode 0600, adopt the
   winner on `AlreadyExists`, hard `corrupt node keypair at <path>` on garbage).
   Refactor the two writers into one helper so the guarantees cannot diverge.
   Then update the "index record persists until TTL" text: with a stable PeerId, a
   node can re-register its own index record, so the limitation becomes "the old
   index record for a rotated identity persists until TTL".
3. **Make `get_remote` mandatory** (Q): drop the default body (or make it return an
   explicit `Err(DhtError("remote read-back not implemented"))`) so no future adapter
   can silently fall back to a local-only read. Fix the two `MockDhtClient`s and the
   example.

**Verification:** `cargo test -p qudag-network` 0 failed (the existing
`test_register_reports_failure_when_replica_rejects` must still fail-real with the
new quorum); a new test that the node PeerId is **identical across two starts** with
the same data dir and that `node_keypair.bin` is 0600 and not rewritten on restart;
`cargo tree -i` unchanged.

### Stage C — bound the relay and the provider path (N, O, P)

1. **Periodic sweep** (N): spawn one background task per relay handler (interval
   `max_idle / 4`, cancelled with the node) that calls `sweep_idle_circuits`, so the
   bound holds without CREATE traffic. Keep the CREATE-path call as the cheap path.
2. **Bump activity on every circuit-advancing event** (O): call `touch_last_activity`
   on CREATED and EXTEND as well as RELAY, so the idle sweep cannot kill a circuit
   that is still being built.
3. **Validate provider content and cap it** (P): in the `AddProvider` arm, reject
   records whose address is not a plausible listen address or whose key is not a
   32-byte DHT key, and enforce a per-key provider cap (e.g. 8) in the validating
   store's `add_provider` before delegating to the inner store. Keep the per-peer
   limiter that Stage 4 added.

**Verification:** `cargo test -p qudag-network --test relay_service_tests` 0 failed
plus a new `test_sweep_runs_without_create_traffic` (a handler with
`max_idle: 50ms` and no CREATEs drops to `circuit_count() == 0` after the interval)
and `test_extend_refreshes_last_activity`; a new provider test asserting an
over-cap or malformed provider record is rejected.

### Stage D — one source of truth, and the paper cuts (R, S, T)

1. **Reconcile the audit configs** (R): make `.cargo/audit.toml` the single source of
   truth and generate/verify `deny.toml`'s `[advisories].ignore` from it — a small
   checked-in script plus a CI step that fails when the two disagree. Delete the
   "mirrored" prose and point at the script.
2. **Harden the two fragile tests** (S): the flood test documents and asserts its
   budget arithmetic explicitly (and fails loudly if the observed inbound count is
   not what the choreography assumes); the concurrency test gains a guard that skips
   with a clear message when the runtime has a single worker, instead of going
   vacuous. Record the mutation check as a comment so the next reviewer can redo it.
3. **Hygiene** (T): commit `P2P_FIX.md`/`P2P_FIX_2.md` (or move them under `docs/`)
   and decide on `AGENTS.md`; make `qudag address register --help` state that
   `--peer` must carry the **P2P-swarm** PeerId on the p2p port (not the relay-swarm
   identity, which is a separate keypair on `--relay-port`); document the ephemeral
   vs persisted identity split in `docs/p2p-consolidation-v2.md`; fix the plan's
   multi-name test commands to put filters after `--`.

**Verification:** the audit-config check fails when one file is edited alone and
passes on the real tree; `cargo test -p qudag-network` 0 failed;
`./target/debug/qudag address register --help` contains the P2P-swarm wording;
`git status` clean.

---

## 3. Exit criteria (continuing the numbering)

37. `cargo audit --deny warnings` exits 0 with **no ignore** for `RUSTSEC-2026-0592`,
    `-0538` or `-0620`, and `cargo tree -i url`, `-i quinn-udp`,
    `-i curve25519-dalek` each show only a fixed version — `cargo audit --deny warnings`
    → exit 0; the three `cargo tree` outputs pasted in the report.
38. The crypto-stack bump is wire-compatible: a fixed signature vector and a `.dark`
    record serialized before the bump still verify and deserialize —
    `cargo test -p qudag-crypto --test <wire-compat test>` → 0 failed, and
    `cargo test -p qudag-network` → 0 failed.
39. rocksdb/libz-sys is either cleared (`cargo tree -i libz-sys` shows ≥ 1.1.33 and
    the ignore is deleted) **or** the blocker is documented with the measured failure
    in both audit files and in `docs/p2p-consolidation-v2.md`.
40. The node identity is stable: two starts on one data dir report the **same**
    `Local peer ID`, `node_keypair.bin` is mode 600, and its inode/size/mtime are
    unchanged after the second start — manual check with `stat -c '%a %i %s %Y'`.
41. Publish requires quorum: with `dht_put_quorum` at its default, a publish against a
    single accepting replica still returns `Err`, while the read-back success path is
    unchanged — `cargo test -p qudag-network --test dark_dht_integration` → 0 failed.
42. Relay circuits are bounded without CREATE traffic: a handler with no inbound
    CREATEs reaches `circuit_count() == 0` after the sweep interval —
    `cargo test -p qudag-network --test relay_service_tests -- test_sweep_runs_without_create_traffic`
    → 0 failed.
43. An EXTEND in flight is not swept as idle —
    `cargo test -p qudag-network --test relay_service_tests -- test_extend_refreshes_last_activity`
    → 0 failed.
44. Malformed or over-cap provider records are rejected —
    `cargo test -p qudag-network --test dht_validation_tests` → 0 failed with the new
    provider test present.
45. The two audit files cannot drift: the check script exits non-zero when one file is
    edited alone and 0 on the committed tree.
46. Stay-green: `cargo test -p qudag-network` ≥ 292 passed / 0 failed, clippy
    `-D warnings` exit 0 on the four touched crates, `bash scripts/validate-v2.sh
    --targeted` exit 0, and criteria 34/35 (two-node `.dark` + relay persistence)
    re-run.

---

## 4. Gates

```bash
cargo build -p qudag-network -p qudag-protocol -p qudag-cli -p qudag-bootstrap-server
cargo test -p qudag-network                 # 286 passed / 0 failed baseline
cargo test -p qudag-crypto --lib            # crypto-stack bump
cargo clippy -p qudag-network -p qudag-protocol -p qudag-cli \
             -p qudag-bootstrap-server --all-targets -- -D warnings
cargo audit --deny warnings
bash scripts/validate-v2.sh --targeted
```

Runtime checks (scratch dirs under `${XDG_STATE_HOME:-~/.local/state}/pi-dev/`,
never inside the repo):

- Two-node `.dark` register/resolve — `qudag start -p <PORT> --relay-port <RELAY> -d
  <SCRATCH>/nodeA -l info`, then `address register`/`resolve` with
  `--peer /ip4/127.0.0.1/tcp/<PORT>/p2p/<P2P-SWARM PeerId>` (the `Local peer ID:` line,
  **not** the `relay swarm listening on …` identity) → exit 0/0, unregistered → exit 1.
- Relay persistence: same relay PeerId across restart, `relay_keypair.bin` mode 600,
  inode/size/mtime unchanged.
- Node identity (new): same `Local peer ID:` across restart, `node_keypair.bin` mode 600.
- Corrupt key files (both): zero-length `relay_keypair.bin` / `node_keypair.bin` →
  exit 1 with `corrupt … keypair at <path>` and no process left running.

---

## 5. Risks and decisions

- **Stage A is the only stage that can break the protocol.** Moving
  `ed25519-dalek`/`x25519-dalek`/`snow` changes the Noise and signature code paths
  that `.dark` records and relay circuits depend on. The wire-compatibility test is a
  prerequisite, not a nice-to-have: write it against the current code **before** the
  bump.
- **A rocksdb bump may be impractical here.** Treat a failed `librocksdb-sys` build as
  a documented blocker with the measured failure, not a stage failure. Do not let it
  block stages B–D.
- **Quorum::Majority can make publishes fail in small networks.** Two nodes means
  Majority needs both. Keep `Quorum::One` configurable, and state the default in the
  CLI help so the operator can see why a publish failed.
- **Persisting the node identity changes observable behaviour**: PeerIds stop rotating,
  so bootstrap/routing tables and `.dark` index records become stable — and any
  operator who relied on rotation loses it. That is the point, but it needs a release
  note.
- **Provider content validation can reject legitimate providers.** Start with the
  structural checks (key length, address shape, per-key cap) and do not attempt
  reachability checks; a too-strict validator would break `get_providers` for honest
  peers.
- **Process note from this harvest:** the local implementer is reliable on small
  single-hunk edits and fails on multi-hunk ones; one stage per commit, tree
  buildable after every step, and never leave an unbounded `await` in a test (a
  five-minute hang cost one run).
