# P2P harvest — remaining issues and outline plan

Status of branch `feat/p2p-harvest-v2` (HEAD `8b511a7`, 16 commits): the harvest is
landed and green — `cargo test --workspace` 898 passed / 0 failed, `cargo test -p
qudag-network` 280 passed, all-targets `clippy -D warnings` clean on the four touched
crates, `scripts/validate-v2.sh --targeted` exit 0 (now including the `network` route).

What is **not** finished is a set of hardening items from the second review, plus two
exit criteria (23, 24) that are only partially satisfied. Nothing here is a functional
regression; the P0 (cross-domain record planting) is closed and property-tested.

Line numbers are as of `8b511a7`.

---

## 1. Issue register

| id | sev | issue | evidence | why it matters |
|---|---|---|---|---|
| A | P1 | Inbound per-peer limiter is **post-store**, so it enforces nothing. The store is `StoreInserts::Unfiltered`, so libp2p-kad writes the record itself and only then emits `InboundRequest::PutRecord { record: None }`; the handler only `warn!`s. | `core/network/src/p2p.rs:868` (Unfiltered), `:1351-1363` (handler), `core/network/src/rate_limit.rs:51` | A remote peer can fill the 1024-record store with junk; legitimate `.dark` records then fail with `MaxRecords`. Criterion 22 is only proven for records the validator rejects, not for accepted-but-unwanted ones. |
| B | P1 | "Fail-real publish" is unproven. `register_domain`'s read-after-write goes through `dht.get`, which answers from the **local** store first, and `put_record` always stores locally first — so it can never observe replica rejection. The test that claims to prove it uses a fake client returning `None`. | `core/network/src/dark_resolver.rs:527-545`; `core/network/tests/dark_dht_integration.rs:386` | Criterion 23 is not actually met: `register_domain` can still report success for a record every replica rejected. |
| C | P1 | Criterion 24 names `test_relay_circuit_table_bounded`, which **does not exist**. No test covers `admit_create` (caps + per-peer CREATE rate) or `sweep_idle_circuits`. | `core/network/src/onion/relay_handler.rs:162-215`; `core/network/tests/relay_service_tests.rs` (only 3 tests) | The bounds are present but unverified — exactly the class of bug that produced the criterion-10 failure (a passing suite that masked a defect). |
| D | P2 | Relay key file has no durability step: `create_new(true).mode(0o600)` at the final path, no tmp+rename+fsync. A crash/ENOSPC mid-write leaves a zero-length key file, and because only `NotFound` recovers, startup then fails **forever**. | `core/network/src/relay_service.rs:99-155` | Turns a transient write failure into a permanently broken node identity. |
| E | P2 | `create_windows` is never pruned (one entry per PeerId, forever), and `RelayLimits` has `max_idle` but no `max_circuit_duration`. | `core/network/src/onion/relay_handler.rs:94-103, 129, 195` | Slow unbounded growth driven by remote peers; circuits can outlive their intended lifetime. |
| F | P2 | Circuit cap is check-then-insert: `circuits.len()` is read under one lock and the insert happens under another, so concurrent CREATEs can overshoot `max_circuits` by up to the cell-task permit count (64). | `core/network/src/onion/relay_handler.rs` (`admit_create` then `handle_create_cell`) | Weakens the DoS bound the caps exist for. |
| G | P2 | Stale inline comment in `remove_domain`: "Free the PeerId for future registrations" contradicts the (correct) doc note that kad `remove_record` is local-only. | `core/network/src/dark_resolver.rs:857` | Misleads the next maintainer about the index-record lifetime. |
| H | P2 | `test_dark_domain_put_requires_quorum` passes for the wrong reason: the `0xab` value is rejected locally by `reject_unknown_types`, so the quorum path is never exercised; the docstring claims otherwise. | `core/network/tests/dark_dht_integration.rs:147-166` | Criterion 23's supporting evidence is weaker than it reads. |
| I | P2 | `cargo audit --deny warnings` (criterion 20, second half) was never run: neither `cargo-audit` nor `cargo-deny` is installed. | — | The "no new vulnerable deps" half of the security gate is unverified. |
| J | P3 | Provider records bypass validation and any cap (`validating_store.rs`), so provider spam is not covered by A. | `core/network/src/dht_validation/validating_store.rs` | Deliberately out of scope for this harvest; record it so it is a conscious decision. |

---

## 2. Outline plan

Three stages, in this order. Each ends green on the standard gates and commits once.

### Stage A — make inbound storage authoritative (fixes A, B, H)

1. Switch the kad store back to `StoreInserts::FilterBoth` so the **application** decides
   what is stored (`p2p.rs:868`). Kad then stops writing records itself and emits
   `InboundRequest::PutRecord { record: Some(..) }`.
2. In that handler, in this order: per-peer limiter (deny → drop + warn), then
   `ValidatingRecordStore::put`, then log the outcome. The limiter now genuinely gates
   storage, which is what criterion 22 needs.
3. Compensate for the lost fail-real signal: a `FilterBoth` put-ack is unconditional, so
   durability must be proven by a **remote** read. Make `register_domain`'s confirmation
   query through a path that cannot be answered by the local store (e.g. a second
   short-lived node, which is what the CLI already does for criterion 10), or add a
   `P2PHandle::dht_get_remote(key)` that issues `get_record` with `Quorum` against
   connected peers and rejects local-only hits.
4. Rewrite `test_dark_domain_put_requires_quorum` so the rejected record fails on a
   *quorum/replication* ground (e.g. a record the replica validator rejects, published
   from a node with one peer that refuses it), not on local type rejection. Add
   `test_inbound_put_limiter_blocks_storage` (flood from one peer → valid `.dark` records
   still store) and `test_register_reports_failure_when_replica_rejects` using two real
   nodes instead of a fake client.

**Verification:** `cargo test -p qudag-network --test dark_dht_integration --test
dht_validation_tests`; plus the two-node CLI check (register on A exit 0, resolve from B
exit 0, unregistered domain exit 1).

### Stage B — bound the relay/onion paths and prove it (fixes C, E, F)

1. `RelayLimits` gains `max_circuit_duration`; `sweep_idle_circuits` also removes circuits
   older than it.
2. Make admission atomic: compute and insert under one `circuits.write()` (reserve the
   slot inside the same lock, or use a counter guarded with the map) so concurrent
   CREATEs cannot overshoot `max_circuits`.
3. Prune `create_windows` in the same sweep (drop entries whose window is older than a
   minute), so the map is bounded by active peers.
4. Add the missing tests: `test_relay_circuit_table_bounded` (fill to the cap, the next
   CREATE is rejected with `OnionError::ResourceLimit`; per-peer cap rejects the 5th from
   one peer), `test_relay_create_rate_limited`, `test_sweep_removes_idle_circuits`.

**Verification:** `cargo test -p qudag-network --test relay_service_tests --test
onion_transport_integration`; the relay-persistence runtime check (same relay PeerId,
`relay_keypair.bin` mode 600).

### Stage C — durability and honesty pass (fixes D, G, I; records J)

1. Relay key write: `create_new` a sibling `.tmp` at 0600, write, `sync_all`, `rename`
   over the final path, then `sync_all` the directory. Recovery: zero-length or
   unparseable key file at the final path is a hard error naming the file (already the
   behaviour) — the tmp+rename is what stops that state from ever being reached.
2. Fix the stale `remove_domain` comment (`dark_resolver.rs:857`) to say the index record
   persists on remote replicas until TTL, matching the doc comment and
   `docs/p2p-consolidation-v2.md`.
3. Install and run the dependency gate: `cargo install cargo-audit` (and `cargo-deny` for
   `deny.toml`), then `cargo audit --deny warnings`. Any advisory that predates this
   branch (e.g. the transitive `hickory-proto` pair) is recorded in `deny.toml` with a
   justification rather than silently ignored.
4. Append J (provider-record spam) to `docs/p2p-consolidation-v2.md` under "known
   limitations" so the gap is explicit.

**Verification:** `cargo audit --deny warnings` exit 0 (or documented ignores);
`cargo build -p qudag-network`; the key-file test (create, restart, same PeerId, mode 600,
and a corrupt-key file produces a clear startup error rather than a new identity).

---

## 3. Exit criteria for this follow-up

26. An inbound flood from one peer cannot prevent a valid `.dark` record from being
    stored, and the limiter denies before storage — `cargo test -p qudag-network --test
    dht_validation_tests test_inbound_put_limiter_blocks_storage` → 0 failed.
27. `register_domain` returns `Err` when every replica rejects the record, proven with two
    real nodes — `cargo test -p qudag-network --test dark_dht_integration
    test_register_reports_failure_when_replica_rejects` → 0 failed.
28. The quorum test fails for quorum reasons, not local type rejection —
    `... --test dark_dht_integration test_dark_domain_put_requires_quorum` asserts on the
    quorum error variant.
29. Relay circuit caps and the CREATE rate limit are enforced and tested —
    `cargo test -p qudag-network --test relay_service_tests
    test_relay_circuit_table_bounded test_relay_create_rate_limited` → 0 failed; idle
    circuits are swept (`test_sweep_removes_idle_circuits`).
30. Relay key file survives a torn write and a corrupt file is a clear hard error —
    `cargo test -p qudag-network --test relay_service_tests test_relay_keypair_survives_torn_write`
    plus a manual corrupt-file start check.
31. Dependency audit is green or documented — `cargo audit --deny warnings` exit 0.

Criteria 1–19, 21, 22, 25 from the main plan must stay green; 10 and 16 must be re-run at
the end because stages A and B touch their code paths.

---

## 4. Gates (same shapes as the main plan)

```bash
cargo build -p qudag-network -p qudag-protocol -p qudag-cli -p qudag-bootstrap-server
cargo test -p qudag-network                 # 280 passed / 0 failed baseline
cargo test -p qudag-network --test dht_validation_tests --test dark_dht_integration \
             --test relay_service_tests --test onion_cell_tests \
             --test onion_transport_integration --test bootstrap_client_tests
cargo test --workspace                      # 898 passed / 0 failed baseline, ~15 min
cargo clippy -p qudag-network -p qudag-protocol -p qudag-cli \
             -p qudag-bootstrap-server --all-targets -- -D warnings
cargo audit --deny warnings                 # after Stage C
bash scripts/validate-v2.sh --targeted
```

Runtime checks after each stage: two-node `.dark` register/resolve (criterion 10) and the
relay persistence/port check (criterion 16), using scratch dirs under
`${XDG_STATE_HOME:-~/.local/state}/pi-dev/` — never inside the repo.

---

## 5. Risks and decisions

- **A trades one weakness for another.** `FilterBoth` restores app-side gating but makes
  the remote put-ack unconditional again; that is acceptable *only* because step A.3 adds
  a remote read-back. Do not do A.1 without A.3.
- **Remote read-back needs a second node**, so the resolver-level test becomes an
  integration test with two in-process `P2PNode`s; keep timeouts bounded (≤10 s) and never
  use bare sleeps as the synchronisation primitive.
- **`cargo audit` may surface pre-existing advisories.** Treat a pre-existing advisory as a
  baseline decision (document in `deny.toml`), not a port failure.
- **A.1 changes inbound storage semantics**, so re-run criteria 10, 11 and 16 afterwards;
  the CLI `--peer` flow and the bootstrap cold start both depend on records landing.
- **Process note from the main run:** the local implementer model failed repeatedly on
  multi-hunk edits (twice destructively). For these stages, prefer one small single-hunk
  edit per tool call, keep the tree buildable after each step, and review the diff before
  committing.
