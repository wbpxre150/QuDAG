# QuDAG Testing Guide

A hands-on guide to what QuDAG **actually does today**, verified against the code on
branch `feat/p2p-harvest-v2` and smoke-tested on this machine (2026-12-02).

**The honest summary:** QuDAG is a quantum-resistant P2P node toolkit. The working
network feature is a Kademlia DHT that stores and replicates signed `.dark` address
records between nodes — you publish a record on one node and fetch it from another.
There is **no chat/message-send CLI** (gossipsub publish/subscribe exists only as a
library API, unused by the binary), and the `exchange` commands are demo stubs.
Besides the network, you get a real encrypted password vault, ML-DSA fingerprinting,
a signed bootstrap server, and peer bookkeeping.

Everything below marked **Verified** was run end-to-end on this machine.

---

## 1. Build and binaries

```bash
cd ~/apps/QuDAG
cargo build -p qudag-cli -p qudag-bootstrap-server
```

This produces the only two binaries you need:

| Binary | Purpose |
|---|---|
| `target/debug/qudag` | The main CLI: node, addresses, vault, peers, MCP |
| `target/debug/qudag-bootstrap-server` | Signed peer-directory server |

Notes:
- The `qudag` binary comes from `tools/cli` (not the `qudag/` library dir, and not
  `cli-standalone/`, which is a non-workspace duplicate).
- Do **not** enable the `rocksdb` feature — it fails to compile on this box (GCC 16
  vs bundled RocksDB headers). The default build is fine.
- The root `examples/` and `tests/` dirs are orphaned (the root is a virtual
  workspace); `cargo run --example ...` from the repo root does not work.

For convenience: `alias qudag=~/apps/QuDAG/target/debug/qudag`

---

## 2. Set up a two-node network (Verified)

Each node runs two libp2p swarms: a **P2P swarm** (`--port`, default 8000) and a
**relay swarm** (`--relay-port`, default 8001). On one machine, every node needs
its own ports and data dir.

**Terminal 1 — node A:**
```bash
qudag start --port 8000 --relay-port 8001 --data-dir ./data1
```

Wait for the startup block, then find this line in the log:
```
INFO core/network/src/p2p.rs: Local peer ID: 12D3KooWFo2RAK...
```
Copy that ID. **Use the `Local peer ID:` (P2P swarm), never the `Relay Peer:` ID** —
the relay identity cannot serve DHT requests and using it causes quorum failures.

**Terminal 2 — node B:**
```bash
qudag start --port 8002 --relay-port 8003 --data-dir ./data2 \
  --peer /ip4/127.0.0.1/tcp/8000/p2p/<NODE_A_LOCAL_PEER_ID>
```

Expected: both nodes print `✓ QuDAG node started successfully`, log
`Connection established with ...`, and emit a `💓 Node heartbeat` every 30 s.
Stop a foreground node with **Ctrl+C**.

Gotchas:
- `--peer` takes a **full multiaddr with `/p2p/<PeerId>`** and is repeatable.
- mDNS discovery is on by default, but explicit `--peer` is the reliable path on
  loopback.
- A running node only learns peers from `--peer` at startup or bootstrap servers.
  It does **not** read `~/.qudag/peers.json` (that belongs to the `peer` CLI, §7).
- Ignore `Failed to reserve circuit on relay ...` warnings and
  `UnsupportedProtocols` requests to relay peers — they are benign noise.

---

## 3. Publish and fetch `.dark` addresses across nodes (Verified)

This is the meaningful node-to-node operation today: `address register` creates a
quantum-resistant record (fresh ML-DSA signing + ML-KEM-768 encryption keypairs,
BLAKE3-derived base58 address) and **puts it into the network DHT**;
`address resolve` **gets it back from a remote node**. Register via node A, then
resolve via node B — that proves the record replicated between machines.

With both nodes from §2 running:

**Register (publish to the DHT):**
```bash
qudag address register testservice \
  --peer /ip4/127.0.0.1/tcp/8000/p2p/<A_ID> \
  --peer /ip4/127.0.0.1/tcp/8002/p2p/<B_ID>
```
Expected output:
```
✓ Successfully registered dark address
  Domain: testservice.dark
  Address: 3rtD4nwWqLGaFG94JpcrNziiD2uq
  Registration time: 1796179567
```
The command also does a read-back through a second fresh node to prove the record
is really on the network before printing success.

**Resolve (fetch from the *other* node only):**
```bash
qudag address resolve testservice.dark \
  --peer /ip4/127.0.0.1/tcp/8002/p2p/<B_ID>
```
Expected: `✓ Domain found:` followed by the record — signing public key,
encryption key size, alias `Test node at testservice`, TTL 3600 s, owner ID,
ML-DSA signature, `Quantum-resistant: ML-DSA + ML-KEM encryption`.

Rules that will bite you:
- **`resolve` requires the `.dark` suffix.** `resolve testservice` fails with
  `✗ Invalid domain format` (verified). `register` accepts bare names and appends
  `.dark` itself.
- **Quorum:** a 2-node network needs **2 accepting replicas** for a put. The
  register command spins up its own ephemeral node, which counts as one — so pass
  at least one real `--peer` (passing both, as above, is safest). A lone node with
  no peers fails with `QuorumFailed`.
- **Without `--peer`, both commands are local-only and in-memory** — the record
  vanishes when the command exits. Always pass `--peer` for network tests.
- Resolve only counts a **remote** DHT hit; a local store hit does not count.
- Records expire after TTL 3600 s. Re-register to refresh.
- The record's service address field is currently hardcoded to `127.0.0.1:8080`
  ("test address") — the cryptography and replication are real, the payload shape
  is fixed.

---

## 4. Signed bootstrap server (fetch Verified)

`qudag-bootstrap-server` is an HTTP directory of peers whose responses are signed
with ML-DSA. Nodes pin the server's public key and **reject unsigned/badly-signed
responses** (fail-closed by default).

**Run the server:**
```bash
target/debug/qudag-bootstrap-server \
  --http-port 8080 --p2p-port 4001 --data-dir ./bsdata
```
Keys are generated on first start into `./bsdata` (`mldsa_signing.key`,
`p2p_keypair.bin`, mode 0600).

**Get its signing public key** (it is not printed at startup; it is in every
`/bootstrap` response):
```bash
curl -s http://127.0.0.1:8080/health
KEY=$(curl -s 'http://127.0.0.1:8080/bootstrap?count=3' \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["signing_public_key"])')
```

**Start a node that trusts it:**
```bash
qudag start --port 8004 --relay-port 8005 --data-dir ./data3 \
  --bootstrap-server http://127.0.0.1:8080 --bootstrap-server-key "$KEY"
```
Verified log output:
```
Querying bootstrap server 1/1: http://127.0.0.1:8080
Successfully retrieved 1 bootstrap peers from http://127.0.0.1:8080
```

Notes:
- `--bootstrap-server` and `--bootstrap-server-key` are repeatable (key: hex or
  base64). With no pinned key, every response is rejected and startup aborts.
- `--bootstrap-fail-open` is a dev-only opt-out: start with an empty peer list
  instead of aborting.
- The server always includes its own multiaddr in responses. **Caveat (observed):**
  it advertises `/ip4/0.0.0.0/tcp/4001/...`, and in our test the node verified the
  signed list but no P2P connection to the server itself appeared in the logs.
  Treat it as a signed peer directory; its value grows once real peers populate it.

---

## 5. Encrypted vault (real, local)

A password-manager-style vault: **AES-256-GCM encryption with an Argon2 KDF**,
stored at `~/.qudag/vault.qdag`. (The ML-KEM/ML-DSA vault layer is present in code
but disabled; `--clipboard` is a stub.) Every operation prompts for the master
password interactively — there is no password flag.

```bash
qudag vault init                          # create vault, set master password
qudag vault add github/alice -u alice --generate --length 20 --symbols
qudag vault list -f tree                  # formats: text | json | tree
qudag vault get github/alice --show       # print the secret (prompts again)
qudag vault update github/alice --generate
qudag vault remove github/alice --force
qudag vault generate -l 24 -s -c 5        # standalone password generator
qudag vault stats
qudag vault export backup.qdag            # encrypted export
qudag vault import backup.qdag --merge
qudag vault passwd                        # change master password
```

`vault add` without `--generate` prompts for the secret. Labels use `/` for
categories (`github/alice`), which the `tree` format and `-c <category>` filter use.

---

## 6. Quantum-resistant fingerprints (Verified)

Generate and self-verify an ML-DSA + BLAKE3 fingerprint of any data string:

```bash
qudag address fingerprint --data "hello qudag"
```
Output (verified): algorithm `ML-DSA + BLAKE3`, fingerprint 64 bytes, signature
3309 bytes, public key 1952 bytes, the hex fingerprint, and
`✓ Fingerprint verification: PASSED`. Takes an arbitrary string via `--data`
(not a key file).

---

## 7. Peer bookkeeping (real, but separate from the running node)

The `peer` commands maintain `~/.qudag/peers.json` and dial addresses with their
**own ephemeral swarm per invocation** — they do not control a running
`qudag start` node. Addresses here are **`host:port`**, not multiaddrs.

```bash
qudag peer add 127.0.0.1:8000        # dials it, then saves to peers.json
qudag peer list --format json
qudag peer test                      # re-dials every known peer, reports latency
qudag peer export --output mypeers.json
qudag peer import mypeers.json --merge
qudag peer ban 127.0.0.1:8000        # local bookkeeping only
qudag peer unban 127.0.0.1:8000
qudag peer remove 127.0.0.1:8000 --force
```

Useful as a reachability checker (`peer test` against your running nodes) and a
peer address notebook. To actually feed peers to a node, use `start --peer` (§2).

---

## 8. Background node lifecycle

```bash
qudag start -b --port 8000 --relay-port 8001   # daemonize
qudag status                                   # local PID-file state only
qudag logs -n 50 -f                            # tail ~/.qudag/qudag.log
qudag restart                                  # background nodes only
qudag stop --force                             # kill
```

Caveats:
- `qudag stop` **without** `--force` always errors ("Graceful shutdown not yet
  implemented"). Foreground nodes: Ctrl+C.
- `stop --force` uses `pgrep -f qudag` — it can match **unrelated processes** with
  "qudag" in their command line. Prefer killing the specific PID.
- `status`/`logs` only see nodes started with `-b` (PID file `~/.qudag/qudag.pid`).
  The detailed RPC status always falls back to "local status only" because the
  node runs no RPC server.
- `qudag systemd [-o FILE]` prints a ready-made systemd unit + install instructions.

---

## 9. MCP server (stdio only)

`qudag mcp start` exposes a JSON-RPC MCP server. **Only `--transport stdio` is
real**; `http`/`websocket` are mocks that bind no socket (so `qudag mcp test`
against them fails, and no curl demo is possible).

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  | qudag mcp start --transport stdio
```
Logs go to stderr; JSON-RPC responses to stdout. Registered tools: `vault`, `dag`,
`network`, `crypto`, `system`, `config`, `qudag_exchange` — but be aware most
return **hardcoded mock data** or "backend not connected" errors. Only
`vault generate` does real work. Treat MCP as plumbing for future integration,
not a feature to test against.

---

## 10. What does NOT work — don't waste time here

| Command | Reality |
|---|---|
| `exchange *` (create-account, transfer, mint, ...) | 100% stubs: hardcoded `alice=1000 / bob=500`, fake tx IDs |
| `address shadow` | Prints a random mock `shadow-<hex>.dark` |
| `network stats`, `network test`, `peer stats` | RPC-only; the node never starts an RPC server → always fail |
| `stop` (graceful), detailed `status` | Not implemented (see §8) |
| `mcp tools` / `mcp resources` / `mcp status` health | Hardcoded lists / mock health check |
| Sending messages node-to-node | **No CLI exists.** Gossipsub `publish`/`subscribe` and raw DHT `put`/`get` are library-only APIs with zero callers in the binary. The DHT record flow in §3 is the only runnable inter-node data path. |
| Root `examples/`, `tests/` | Orphaned dirs, not buildable via cargo in this workspace |

---

## 11. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `QuorumFailed { success: [...], quorum: 3 }` on register | Too few DHT-capable replicas. Pass `--peer` for **both** nodes, and make sure the IDs are the P2P `Local peer ID:`, not `Relay Peer:` |
| `--peer multiaddr ... is missing the /p2p/<PeerId> component` | Append `/p2p/<Local peer ID>` to the multiaddr |
| `✗ Invalid domain format: name` on resolve | Use `name.dark` — resolve requires the suffix |
| `✗ Domain not found` (exit 1) | Record expired (TTL 3600 s), or you resolved against a node that never saw the put — re-register with both peers |
| Node aborts at startup with bootstrap errors | Fail-closed: wrong/missing `--bootstrap-server-key`, or server unreachable. Fix the key, or use `--bootstrap-fail-open` for dev |
| Port already in use | Each node needs unique `--port`, `--relay-port`, and `--data-dir` |
| Register "succeeds" but resolve finds nothing later | You registered without `--peer` — that path is in-memory only and dies with the command |

---

## 12. Suggested 10-minute test session

1. Build (§1).
2. Start nodes A and B (§2), confirm `Connection established` in both logs.
3. `address register myservice --peer <A> --peer <B>` (§3) → note the base58 address.
4. `address resolve myservice.dark --peer <B>` → record fetched **from the other
   node**: the network works.
5. `address fingerprint --data "test"` (§6) → verification PASSED.
6. `vault init` → `vault add demo/me -u me --generate` → `vault get demo/me --show` (§5).
7. `peer add 127.0.0.1:8000` → `peer test` (§7) → latency report.
8. Optional: bootstrap server + pinned-key node start (§4).
9. Ctrl+C both nodes; delete `./data1 ./data2 ./bsdata` to reset.
