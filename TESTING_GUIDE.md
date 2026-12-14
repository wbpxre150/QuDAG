# QuDAG Manual Test: one bootstrap server, three TUIs, three machines

A single end-to-end manual test of the QuDAG network as it actually behaves today:

1. one **bootstrap server** that hands out peer addresses over plain HTTP,
2. **three nodes** on three different machines, each driven by its own **TUI**,
3. `.dark` identity registration over the DHT, and
4. an encrypted message from one machine to another through an onion circuit.

Everything here was run against the code on `feat/p2p-harvest-v2`. Expected outputs
are real observed output, trimmed of log noise.

---

## 0. What this test proves (and what it does not)

| Proves | Does not prove |
|---|---|
| A node joins the network with **nothing but a URL** — no keys, no `--peer` | That the network survives an untrusted internet (the bootstrap endpoint is unsigned plaintext — see §11) |
| The bootstrap server is a **live Kademlia participant**: it learns peers from their joins and serves them to later joiners | That it relays traffic or stores `.dark` records (it does neither) |
| `.dark` records replicate over the DHT and are signature-verified | Anything about the `exchange` / `network` TUI tabs (stubs) |
| A message travels an onion circuit and is decrypted only by the recipient | Vault, MCP, or the legacy testnet — out of scope here |

**Minimum topology is three nodes**, not two: `messenger send` builds a 2-hop circuit
(one relay + the recipient). With two nodes you get
`not enough live nodes in directory for intermediates: have 0, need 1`.

---

## 1. Machines and ports

Three machines run a node **and** a TUI. The bootstrap server is a fourth process —
on its own host if you have one, otherwise on machine **A** (it is a separate binary
with its own ports, so co-locating is fine).

| Machine | Role | P2P `--port` | relay `--relay-port` | RPC `--rpc-port` | TUI |
|---|---|---|---|---|---|
| `BS` (or A) | bootstrap server | `4001` (its p2p) | — | — | — |
| `A` | **relay** node (`--relay --testnet`) | `8000` | `8001` | `9090` | yes |
| `B` | client (alice) | `8000` | `8001` | `9090` | yes |
| `C` | client (bob) | `8000` | `8001` | `9090` | yes |

The same port numbers are fine on every machine because they are different hosts.
If you co-locate anything, give each process its own ports **and** its own
`--data-dir`.

Find each machine's IP and write it down — you will substitute these everywhere:

```bash
ip -4 addr show scope global | awk '/inet /{print $2}'
#   e.g. 192.168.0.16/24  ->  BS_IP=192.168.0.16
```

Throughout this guide: `BS_IP`, `A_IP`, `B_IP`, `C_IP` are those addresses.

---

## 2. Build

On **every** machine that runs a node (A, B, C) and on the bootstrap host:

```bash
cd ~/apps/QuDAG
cargo build -p qudag-cli -p qudag-bootstrap-server -p qudag-tui
```

You get three binaries you need:

| Binary | Runs on | Purpose |
|---|---|---|
| `target/debug/qudag` | A, B, C | the node (and the CLI that talks to it) |
| `target/debug/qudag-tui` | A, B, C | the TUI — a client of the node's loopback RPC |
| `target/debug/qudag-bootstrap-server` | BS | the HTTP peer directory |

Notes that save time:

- Do **not** enable the `rocksdb` feature; it does not compile on this toolchain.
- The `qudag` binary comes from `tools/cli`. `cli-standalone/` is a non-workspace
  duplicate — ignore it.
- For convenience: `alias qudag=~/apps/QuDAG/target/debug/qudag`

---

## 3. Open the firewall

Nothing works if you skip this. On the bootstrap host open the **HTTP** port and the
**p2p** port; on A, B, C open the **p2p** port (and the relay port if you want other
machines to route through it):

```bash
# BS host
sudo ufw allow 8080/tcp && sudo ufw allow 4001/tcp
# A, B, C
sudo ufw allow 8000/tcp && sudo ufw allow 8001/tcp
```

The node's JSON-RPC server binds **127.0.0.1 only**. The TUI must run on the same
machine as the node it drives — there is no remote RPC to expose.

---

## 4. Start the bootstrap server (machine `BS`)

```bash
target/debug/qudag-bootstrap-server \
  --http-port 8080 \
  --p2p-port 4001 \
  --advertise-host BS_IP \
  --data-dir ./bsdata
```

`--advertise-host` is the flag that matters. It is the address the server publishes
**for its own libp2p port** so that joining nodes can dial it. Leave it out and the
server has no dialable address of its own to hand out; pass `0.0.0.0` and it refuses
to start (unspecified addresses are rejected on purpose).

Expected startup:

```
INFO qudag_bootstrap_server: Bootstrap server PeerID: 12D3KooW…
INFO qudag_bootstrap_server: Advertising own address: /ip4/BS_IP/tcp/4001/p2p/12D3KooW…
INFO qudag_bootstrap_server::dht_manager: DHT listening on 0.0.0.0:4001 (server mode)
INFO qudag_bootstrap_server: bootstrap server listening on http://0.0.0.0:8080
```

Checkpoint — from any machine:

```bash
curl -s http://BS_IP:8080/health
#   {"status":"waiting_for_peers","peer_count":0,"connected_peers":0}

curl -s http://BS_IP:8080/
#   {"peers":["/ip4/BS_IP/tcp/4001/p2p/12D3KooW…"],"count":1,"ttl_seconds":300}
```

Both routes — `/` and `/bootstrap` — return the same document. The one entry is the
server's own address: that is what makes a cold server still useful.

**Write down the server's PeerID** from the log line above; you will compare it
against `Connected peers` later.

| Flag | Default | Meaning |
|---|---|---|
| `--http-port` | `8080` | the HTTP endpoint (`/`, `/bootstrap`, `/health`) |
| `--p2p-port` | `4001` | the server's libp2p port — **joining nodes dial this** |
| `--advertise-host` | — | IP literal or DNS name published as the server's own address |
| `--data-dir` | `./data` | holds `p2p_keypair.bin` (mode 0600); keep it, a new one is a new PeerID |
| `--peer` | — | repeatable seed multiaddr, e.g. `/ip4/A_IP/tcp/8000/p2p/<A id>` |
| `--bootstrap-url` | — | repeatable upstream `/bootstrap` URL to chain seeds from |
| `--ttl-seconds` | `300` | advisory cache TTL echoed in responses |
| `--bootstrap-mode-threshold` | `10` | peers before the server stops calling itself `bootstrapping` |

---

## 5. Start the relay node (machine `A`)

Machine A is the relay, so it gets the relay identity (`--relay --testnet` mines the
`R` prefix that makes senders prefer it as an intermediate).

```bash
qudag start --relay --testnet \
  --port 8000 --relay-port 8001 --rpc-port 9090 \
  --advertise-host A_IP \
  --bootstrap-server http://BS_IP:8080 \
  --data-dir ./data-a
```

Two flags decide whether this works across machines:

| Flag | Why |
|---|---|
| `--advertise-host A_IP` | the relay swarm advertises this. The default (`127.0.0.1`) only works for a single-host testnet |
| `--bootstrap-server http://BS_IP:8080` | **this is the whole join procedure.** No key, no `--peer` |

Expected log lines:

```
INFO qudag_bootstrap_server…: Querying bootstrap server 1/1: http://BS_IP:8080
INFO …bootstrap.rs: Successfully retrieved 1 bootstrap peers from http://BS_IP:8080
INFO core/network/src/p2p.rs: Local peer ID: 12D3KooW…      <-- A's id, note it
INFO core/network/src/p2p.rs: P2P node started
```

Confirm the role:

```bash
qudag messenger status --rpc-port 9090
#   Node role: relay
```

Checkpoint — the server has already learned A, with nobody seeding it:

```bash
curl -s http://BS_IP:8080/health
#   {"status":"bootstrapping","peer_count":1,"connected_peers":1}
curl -s http://BS_IP:8080/bootstrap
#   {"peers":["/ip4/BS_IP/tcp/4001/p2p/…","/ip4/A_IP/tcp/8000/p2p/<A id>"],"count":2,"ttl_seconds":300}
```

This is the behaviour worth internalising: A joined by **fetching over HTTP**, and
because the server's own address was in that list, A dialled the server's p2p port —
so the server now knows A and can hand it to everyone else. No manual seeding step.

> Use a **fresh** `--data-dir` for the relay. Pointing `--relay` at a directory first
> created as a client fails loudly and intentionally:
> `relay role conflict: existing node keypair … without the required relay prefix`.

---

## 6. Start the two client nodes (machines `B` and `C`)

Identical command on each, with that machine's own IP:

```bash
# machine B (alice)
qudag start \
  --port 8000 --relay-port 8001 --rpc-port 9090 \
  --advertise-host B_IP \
  --bootstrap-server http://BS_IP:8080 \
  --data-dir ./data-b

# machine C (bob)
qudag start \
  --port 8000 --relay-port 8001 --rpc-port 9090 \
  --advertise-host C_IP \
  --bootstrap-server http://BS_IP:8080 \
  --data-dir ./data-c
```

There is no `--bootstrap-server-key` flag any more — if you are following an older
guide that tells you to extract a 3.9 KB hex key from `/bootstrap` and pass it, that
step is gone. The endpoint is unsigned plain JSON.

Expected on B (C gets one more peer than B did):

```
Successfully retrieved 2 bootstrap peers from http://BS_IP:8080
P2P node started
```

Checkpoint — the directory grew, and each client sees the others:

```bash
curl -s http://BS_IP:8080/health
#   {"status":"bootstrapping","peer_count":3,"connected_peers":3}

qudag messenger status --rpc-port 9090     # on B, then on C
#   Connected peers: 4          <-- >= 2 is what matters
```

**`Connected peers` will usually exceed the number of machines.** Every QuDAG node
runs two libp2p swarms (the P2P swarm and the relay swarm) with distinct PeerIDs, and
both may connect. Three machines typically show 4–6 connected peers. What matters is
that each client sees **at least the relay and the other client**.

If a client sees only the server, its LAN address is probably unreachable — check
`--advertise-host`, the firewall, and §10.

---

## 7. Launch the TUI on each machine

The TUI is just another client of the node's loopback RPC. On each of A, B and C, in
its own terminal:

```bash
target/debug/qudag-tui --rpc-port 9090
```

| Flag | Default | Meaning |
|---|---|---|
| `--rpc-host` | `127.0.0.1` | the node binds loopback only, so this rarely changes |
| `--rpc-port` | `9090` | which node to drive |
| `--dump <tab>` | — | headless: render one frame and exit 0 (no TTY needed) |

It needs a real terminal (raw mode + alternate screen). One TUI drives one node; do
not open two TUIs on the same node — the node rate-limits **60 requests/minute per
IP** and drops the socket when you exceed it.

### Keys

| Key | View mode | Edit mode (typing into a field) |
|---|---|---|
| `Tab` | next tab | inert |
| `Enter` | start editing, or run the pane's action | submit, return to view mode |
| `Esc` | cancel / clear the focused input | clear the field, leave edit mode |
| `r` | refresh the focused pane | types `r` |
| `?` | toggle help overlay | types `?` |
| `q` | quit | types `q` |
| `Up`/`Down` | Contacts: move selection · Send/Contacts: switch field | same |
| `Delete` | Contacts: remove the selected contact | inert |
| `Ctrl+C` | quit (also `SIGINT`/`SIGTERM`; terminal always restored) | quit |

Characters only reach a field **while you are editing** — press `Enter` first. That is
what lets you type `bob.dark` or a message containing `q` without quitting.

### The ten tabs

| Tab | What it does |
|---|---|
| `identity` | shows dark address, PeerID, key fingerprint; type a name to create `name.dark` |
| `status` | node role, connected peers, circuits, dropped inbound (read-only) |
| `contacts` | contact list with fingerprints; add by address; `Delete` removes |
| `send` | address + text; reports message id and circuit hops |
| `inbox` | oldest first; **auto-refreshes every 2 s while focused** |
| `read` | 1-based index → decrypted plaintext |
| `dht` | domains registered, last resolve, quorum (read-only) |
| `dark` | registration status, domain check, register, revoke warning |
| `exchange` | **stub** — no data source |
| `network` | **stub** — no network manager |

**Gotcha:** switching tabs does not fetch. A pane loads on `r` or when its own action
runs. If a pane still says "no … loaded yet", press `r`.

### Headless alternative

Over SSH, or to script the checkpoints, every pane has a `--dump`:

```bash
target/debug/qudag-tui --dump status  --rpc-port 9090
target/debug/qudag-tui --dump inbox   --rpc-port 9090
```

Renders one 100×30 frame and exits 0 — safe with no node running (the frame then says
`node not listening on 127.0.0.1:9090`).

---

## 8. The test itself

Work left to right: A (relay), B (alice), C (bob). Run each step on the machine named.

### 8.1 Create identities — `identity` tab on all three

On **A**, **B**, **C**: `Tab` to `identity`, press `Enter`, type the name, `Enter`.

| Machine | Type | Result |
|---|---|---|
| A | `relay` | `relay.dark` |
| B | `alice` | `alice.dark` |
| C | `bob` | `bob.dark` |

The pane then shows the dark address, the node's PeerID (it equals the node's
`Local peer ID:`), the ML-DSA signing-key fingerprint, and the 1184-byte ML-KEM key.
Fingerprints are shown, never raw key arrays.

Headless check:

```bash
target/debug/qudag-tui --dump identity --rpc-port 9090
#   dark address: alice.dark
#   signing key fingerprint: 48599c30…
```

### 8.2 Publish the `.dark` record — `dark` tab on all three

On each machine: `Tab` to `dark`, press `Enter` with the domain field **empty** to
register the node's own identity, `Enter` to submit.

The pane re-reads `messenger_dark_status` afterwards and reports what the node says:

```
registered: yes
```

It is normal for the register call itself to return `QuorumFailed` on a small mesh
while the status still ends up `registered: yes` — the pane deliberately shows the
node's own state rather than the call's return value.

Headless check (from the CLI, same RPC):

```bash
qudag messenger dark register --rpc-port 9090
#   ✓ already registered: alice.dark
#     Addresses: 4
```

### 8.3 Cross-check the record came over the network — `dark` tab on C

On **C**, use the `dark` tab's domain check with `alice.dark`. Expected:

```
Signature: verified
```

That is the DHT working: C fetched alice's record from other nodes and verified its
signature. A fingerprint matching B's identity pane is the proof it is the same key.

### 8.4 Add contacts — `contacts` tab on B and C

On **B**: `Enter`, type `bob.dark`, `Enter`.
On **C**: `Enter`, type `alice.dark`, `Enter`.

Expected line:

```
✓ Contact added (keys verified via DHT record signature)
```

The list row shows the address, display name, fingerprint and PeerID.
`Up`/`Down` select, `Delete` removes.

### 8.5 Send — `send` tab on B

On **B**: `Enter`, type `bob.dark`, `Down`, type `hello from the manual test`, `Enter`.

Expected:

```
✓ Message sent to bob.dark
  Message ID: c4f11b8a-…
  Circuit hops: <relay PeerID> -> <bob PeerID>
```

The hops line is the test's centrepiece: two hops, **through A**, to C.

### 8.6 Receive and read — `inbox` then `read` on C

On **C**: `Tab` to `inbox` and leave it focused — it polls every 2 s. Within a couple
of seconds:

```
1. alice.dark @ 1797248727 [unread]
```

Then `Tab` to `read`, `Enter`, type `1`, `Enter`:

```
From: alice.dark
Time: 1797248727
hello from the manual test
```

Marked read. The message was decrypted by C's node and persisted — the TUI only
fetches it.

### 8.7 Telemetry — `dht` tab

On any machine:

```
domains registered: 1
quorum: 2
last resolve: alice.dark (found)
```

---

## 9. Pass / fail checklist

Tick every line. Any miss is a real failure, not a timing artefact — re-read §10.

- [ ] `/health` on BS returned 200 with `{"status","peer_count","connected_peers"}` only.
- [ ] A virgin `/bootstrap` returned the **server's own** address and `count: 1`.
- [ ] A joined with only `--bootstrap-server` — log said `Successfully retrieved 1 bootstrap peers`, no key anywhere.
- [ ] BS `peer_count` went `1` → `2` → `3` as A, B, C joined, with no `--peer` seeding.
- [ ] Every `/bootstrap` and `/` body contains **no** `0.0.0.0` or `::` address.
- [ ] Each client's `Connected peers` ≥ 2, including the relay.
- [ ] Three TUIs each show their own dark address and a fingerprint.
- [ ] `dark register` on all three ends with `registered: yes`.
- [ ] C's `dark` check of `alice.dark` says `Signature: verified`.
- [ ] B's send reports **2 circuit hops** through the relay.
- [ ] C's inbox shows the message and `read 1` prints the exact plaintext.
- [ ] The relay's log does **not** contain the plaintext: `grep -c "hello from the manual test" relay.log` → `0`.

---

## 10. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `{"peers":[],...}` from `/bootstrap` forever | Server started without `--advertise-host`, so it has no dialable address of its own; nothing can dial in. Set it to `BS_IP` (or a DNS name). |
| Server exits with `invalid --advertise-host '0.0.0.0': unspecified address` | Intentional. Use the machine's real IP or a DNS name. |
| Node exits: `bootstrap server http://… unreachable` | BS not running, wrong port, or firewall. This is fail-closed by default — `--bootstrap-fail-open` starts with an empty list instead (dev only). |
| `Successfully retrieved N bootstrap peers` but no real peers | Only the server's own address came back: no node has joined yet. Start A first. |
| Node never learns a peer that joined later | The list is read **once at startup**. Restart the node, or pass `--peer` explicitly. |
| `not enough live nodes in directory for intermediates: have 0, need 1` | Fewer than 3 connected nodes. `send` needs relay + recipient. |
| `target peer … did not appear in the onion directory within 10 s` | LAN unreachable: firewall, wrong `--advertise-host`, or the peer is not actually connected. Check `messenger status` and `ss -ltn`. |
| `RPC error -32000: dark domain error: Domain not found` | Recipient never registered, or the 24 h TTL expired. Re-register on C. |
| `DomainKeyMismatch` on register | The domain belongs to a different signing key. Pick another `--name`. |
| `relay role conflict: existing node keypair … without the required relay prefix` | `--relay` on a data dir first created as a client. Use a fresh `--data-dir` for the relay. |
| `Failed to start RPC server on port 9090: Address already in use` | Two nodes on one machine sharing `--rpc-port`. Give each its own. |
| TUI says `node not listening on 127.0.0.1:9090` | Wrong `--rpc-port`, or the node is down. The TUI never retries — it just reports. |
| TUI shows "no … loaded yet" after switching tabs | By design: switching tabs does not fetch. Press `r`. |
| TUI refuses further calls with a "rate-limit budget" note | The node allows 60 req/min per IP; inbox polling alone is 30/min. Don't run two TUIs on one node. |
| `--peer multiaddr … is missing the /p2p/<PeerId> component` | Append `/p2p/<Local peer ID>`. |
| Ignore `Failed to reserve circuit on relay …` / `UnsupportedProtocols` | Benign noise on every node. |
| `Want stricter address policy` on an untrusted network | `QUDAG_STRICT_PEER_ADDRESSES=1` makes contacts' loopback/private/link-local addresses non-dialable (default keeps them for LAN runs). |

---

## 11. What the bootstrap server is, honestly

- It is a **plaintext, unsigned** HTTP directory. Anyone who can answer on that URL
  can feed your nodes a peer list, and a compromised server can steer joins. Put it
  behind TLS (a reverse proxy to your domain is the intended deployment) or keep it
  on a network you trust. There is no key pinning any more by design — that was the
  friction this rewrite removed.
- It **is** a Kademlia participant: it dials its `--peer` seeds, walks the DHT on a
  60 s cycle, ingests discovered peers, and serves the connected ones. It learns
  nodes that join it.
- It **is not** an onion relay. Circuits still need a real relay node (§5) plus the
  recipient.
- It does **not** store `.dark` records or relay messages — those live in the node
  DHT and in the nodes' own storage.
- It advertises the peers it has **connected** to. It will also list a node's
  relay-swarm identity, which is a genuinely connected libp2p peer that runs no
  Kademlia — a joiner may dial it and find it cannot answer DHT queries. Harmless,
  known, and tracked.
- Cold start is honest: a brand-new server with no `--advertise-host` and no seeds
  returns `{"peers":[],"count":0,"ttl_seconds":300}` with HTTP 200, and `/health`
  says `waiting_for_peers`.

---

## 12. Reset

```bash
# on A, B, C: Ctrl+C the TUI, then stop the node
kill <node pid>          # `qudag stop` is unimplemented; `stop --force` pgrep-matches unrelated processes

# on BS
kill <server pid>

# then, on each machine
rm -rf ./data-a ./data-b ./data-c ./bsdata
```

Keep `./bsdata` if you want the server to retain its PeerID — a new data dir means a
new PeerID and every previously published address for it goes stale.

---

## Appendix: the wire contract

`GET /` and `GET /bootstrap` (identical), `?count=N` optional (default 3):

```json
{"peers":["/ip4/192.168.0.16/tcp/8000/p2p/12D3KooW…"],"count":1,"ttl_seconds":300}
```

- `peers` — dialable multiaddrs, each with a `/p2p/<PeerId>` suffix. A random sample
  of connected peers, plus the server's own advertised address.
- `count` — `peers.len()`. `?count=N` bounds only the sample, so the array can hold up
  to N+1 entries (the server's own address is prepended).
- `ttl_seconds` — advisory cache hint from `--ttl-seconds`. The client does not
  reject stale lists.

`GET /health`:

```json
{"status":"bootstrapping","peer_count":3,"connected_peers":3}
```

`status` is one of `waiting_for_peers` / `bootstrapping` / `healthy` / `degraded` /
`unhealthy`. `peer_count` counts peers the server knows; `connected_peers` counts the
ones it is actually connected to. Both are truthful — a peer merely discovered over
the DHT is never counted as connected, never advertised, and decays away.

Errors are JSON: `400 {"error":"invalid_count","message":"…"}` for a non-numeric
`count`.
