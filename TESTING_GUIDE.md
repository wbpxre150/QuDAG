# QuDAG Testing Guide

A hands-on guide to what QuDAG **actually does today**, verified against the code on
branch `feat/p2p-harvest-v2` and smoke-tested on this machine (2026-12-02).

**The honest summary:** QuDAG is a quantum-resistant P2P node toolkit. Two network
features are real:

1. A Kademlia DHT that stores and replicates signed `.dark` address records between
   nodes — publish on one node, fetch from another.
2. **End-to-end encrypted messaging** (`qudag messenger …`): an identity-bound `.dark`
   registration, signature-verified contact keys, and messages sent through an
   **onion circuit that exits at the recipient**, so an intermediate relay forwards
   cells without being able to read them. The node decrypts and persists inbound
   messages, so `inbox` / `read` work over RPC.

The CLI talks to the running node over a **loopback JSON-RPC server** (`--rpc-port`,
default 9090) — it never opens the data directory itself. Besides the network you get
a real encrypted password vault, ML-DSA fingerprinting, a signed bootstrap server, and
peer bookkeeping. The `exchange` commands are demo stubs. There is a real TUI
(`qudag-tui`, §15) that drives the same messenger RPCs as the CLI.

Everything below marked **Verified** was run end-to-end on this machine (the LAN
topology in §2–§5 was verified as three nodes on one host; the only difference on real
machines is the IPs and the `--advertise-host` flag).

---

## 1. Build and binaries

```bash
cd ~/apps/QuDAG
cargo build -p qudag-cli -p qudag-bootstrap-server
```

This produces the only two binaries you need:

| Binary | Purpose |
|---|---|
| `target/debug/qudag` | The main CLI: node, messenger, addresses, vault, peers, MCP |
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

## 2. LAN topology: three machines

**Why three?** `messenger send` builds a **2-hop** circuit: one intermediate
(the relay) plus the recipient. With only two nodes you get
`not enough live nodes in directory for intermediates: have 0, need 1`. So the
minimum real topology is:

| Machine | Role | `--port` (P2P) | `--relay-port` | `--rpc-port` |
|---|---|---|---|---|
| `relay` | relay (`--relay --testnet`) | 8000 | 8001 | 9090 |
| `alice` | sender (client) | 8000 | 8001 | 9090 |
| `bob` | recipient (client) | 8000 | 8001 | 9090 |

Ports may be identical across machines (different hosts). On one machine, every node
needs its own ports **and** its own `--data-dir` — see §2.4.

### 2.1 Two flags that decide whether LAN works

| Flag | Why it matters |
|---|---|
| `--advertise-host <LAN_IP>` | The **relay swarm** advertises this address. Default `127.0.0.1` "only works for local testnets" — on a LAN you must set each machine's own LAN IP. |
| `--peer <multiaddr>` | Explicit bootstrap connection. mDNS is on by default but is unreliable across VLANs/AP isolation; `--peer` is the reliable path. |

The **P2P swarm** needs nothing special: it listens on `/ip4/0.0.0.0/tcp/<port>` and
automatically advertises every interface address, so the `.dark` records it publishes
carry the real LAN IP (e.g. `/ip4/192.168.0.16/tcp/8000`).

The **JSON-RPC server binds `127.0.0.1` only**. Run `qudag messenger …` on the same
machine as the node it talks to — there is no remote RPC to expose or secure.

Find each machine's IP:

```bash
ip -4 addr show scope global | awk '/inet /{print $2}'   # e.g. 192.168.0.16/24
```

### 2.2 Firewall

Open the P2P port and the relay port on each machine (the RPC port stays local):

```bash
# ufw
sudo ufw allow 8000/tcp && sudo ufw allow 8001/tcp
# firewalld
sudo firewall-cmd --add-port=8000/tcp --add-port=8001/tcp && sudo firewall-cmd --reload
```

Nothing works if you skip this — the symptom is
`target peer … did not appear in the onion directory within 10 s` (§14).

### 2.3 Start the relay (machine `relay`)

```bash
qudag start --relay --testnet \
  --port 8000 --relay-port 8001 --rpc-port 9090 \
  --advertise-host <LAN_IP_RELAY> \
  --data-dir ./data-relay
```

- `--relay --testnet` gives the node a **vanity-prefixed PeerID** (`R` for testnet,
  `RL` for production) so senders prefer it as an intermediate. Testnet generation is
  instant; production vanity mining is slow.
- **Use a fresh `--data-dir`.** Starting a data dir first created as a client with
  `--relay` fails loudly:
  `relay role conflict: existing node keypair at …/node_keypair.bin has PeerID … without the required relay prefix; start with a fresh --data-dir to create a relay identity`.
  That error is intentional — the relay prefix is a stable identity property, never
  silently regenerated.

From the startup block, note two IDs (they differ):

```
INFO core/network/src/p2p.rs: Local peer ID: 12D3KooW…   <-- use THIS one
… Relay Peer: 12D3KooWF…                                  <-- relay swarm, not for DHT/--peer
```

Confirm the role:

```bash
qudag messenger status --rpc-port 9090
#   Node role: relay
```

### 2.4 Start the two clients (machines `alice`, `bob`)

```bash
# machine alice
qudag start --port 8000 --relay-port 8001 --rpc-port 9090 \
  --advertise-host <LAN_IP_ALICE> \
  --peer /ip4/<LAN_IP_RELAY>/tcp/8000/p2p/<RELAY_LOCAL_PEER_ID> \
  --data-dir ./data-alice

# machine bob
qudag start --port 8000 --relay-port 8001 --rpc-port 9090 \
  --advertise-host <LAN_IP_BOB> \
  --peer /ip4/<LAN_IP_RELAY>/tcp/8000/p2p/<RELAY_LOCAL_PEER_ID> \
  --data-dir ./data-bob
```

`--peer` takes a **full multiaddr including `/p2p/<PeerId>`** and is repeatable. If
your LAN blocks mDNS, also cross-connect the clients:
`--peer /ip4/<LAN_IP_BOB>/tcp/8000/p2p/<BOB_LOCAL_PEER_ID>` on alice.

**Running two nodes on one machine instead?** Give each its own three ports and data
dir, and keep `--advertise-host` at the loopback default:

```bash
qudag start --port 18110 --relay-port 18111 --rpc-port 9090  --data-dir ./scratch/relay --relay --testnet
qudag start --port 18120 --relay-port 18121 --rpc-port 19090 --data-dir ./scratch/a --peer /ip4/127.0.0.1/tcp/18110/p2p/<RELAY>
qudag start --port 18130 --relay-port 18131 --rpc-port 19091 --data-dir ./scratch/b --peer /ip4/127.0.0.1/tcp/18110/p2p/<RELAY>
```

### 2.5 Confirm the mesh

On each client:

```bash
qudag messenger status --rpc-port 9090
```

Expected (Verified):

```
✓ Node status
  Node role: client
  Dark Address: none (create with `qudag messenger identity --name <name>`)
  Connected peers: 2
    - 12D3KooW…   (relay)
    - 12D3KooW…   (the other client)
  Circuits built: 0
  Dropped inbound: 0
```

`Connected peers` must include **both** the relay and the other client before you send
(§4). If a client only sees the relay, add an explicit `--peer` to the other client.

### 2.6 Verify what each node advertises (Verified)

Before blaming the network, confirm the addresses that actually go on the wire:

```bash
grep "Listening on" relay.log alice.log bob.log | grep -v 127.0.0.1
#   Listening on /ip4/192.168.0.16/tcp/8000      <- P2P swarm, real LAN IP
grep "p2p-circuit" relay.log | head -1
#   …/ip4/192.168.0.16/tcp/8001/p2p/<relay>/p2p-circuit/p2p/<alice>
```

The P2P swarm expands `0.0.0.0` into every interface address (that is what lands in
`.dark` records). The relay swarm's startup line
`relay swarm listening on /ip4/127.0.0.1/tcp/8001` is just the *first* expanded
interface — the address it actually advertises is `--advertise-host`, visible in the
`p2p-circuit` listener line above. If `--advertise-host` is wrong, cross-machine
circuits fail even though both nodes look healthy.

Gotchas:
- Use the `Local peer ID:` (P2P swarm) everywhere. The `Relay Peer:` ID cannot serve
  DHT requests and causes quorum failures.
- A running node only learns peers from `--peer` at startup or from bootstrap servers
  (§7 — a bootstrap directory has to be seeded before it can hand out addresses);
  it does **not** read `~/.qudag/peers.json` (that belongs to the `peer` CLI, §10).
- Ignore `Failed to reserve circuit on relay …` and `UnsupportedProtocols` warnings —
  benign noise.

---

## 3. Messenger: identity and `.dark` registration (Verified)

All messenger commands are RPC calls to the local node. `--rpc-port` may be given
before or after the subcommand.

| Command | Does |
|---|---|
| `messenger identity [--name alice]` | Show the identity, creating `alice.dark` if `--name` is given |
| `messenger status` | Node role, dark address, connected peers, circuits, dropped inbound |
| `messenger dark register \| revoke \| check <d> \| status` | Publish / tombstone / verify / inspect the `.dark` record |
| `messenger contacts add <d> \| remove <d> \| list` | Manage contacts (keys resolved + signature-verified) |
| `messenger send <d> "text"` | Encrypt + sign, build a circuit, send |
| `messenger inbox` / `messenger read <n>` | List / decrypt inbox (1-based index, marks read) |
| `messenger dht-metrics` | Domains registered, last resolve, quorum |

### 3.1 Create identities

```bash
# machine alice
qudag messenger identity --name alice --rpc-port 9090
# machine bob
qudag messenger identity --name bob   --rpc-port 9090
```

Verified output:

```
✓ Messenger identity
  Dark Address: alice.dark
  App Peer ID: 12D3KooW…            (equals the node's "Local peer ID:")
  Signing key: ML-DSA-65 (fingerprint a891d1ca…)
  KEM key: ML-KEM-768 (1184 bytes)
```

Persisted at `<data-dir>/messenger/identity.json`. The identity is created once and
reused; `--name` is only needed the first time.

### 3.2 Publish the `.dark` record to the DHT

```bash
qudag messenger dark register --rpc-port 9090      # on alice AND bob
```

Verified:

```
✓ Dark address registered: alice.dark
  Expires at: 1796304654
  Addresses: 4
```

Re-running is idempotent and prints `✓ already registered: alice.dark`.

The published record is **identity-bound**: it carries the identity's ML-DSA signing
key, its ML-KEM public key, the node's P2P PeerID and its live LAN addresses, all
signed by the identity key. TTL is **24 h** (`DARK_TTL_SECS = 86_400`).

Failure modes:
- A domain registered under a **different** signing key is refused with
  `MessengerError::DomainKeyMismatch` — pick another `--name`. (The DHT validator
  enforces exclusive ownership per key, so "rebinding" would be a lie.)
- An **expired** local record is dropped and republished automatically.

### 3.3 Resolve from the other machine

```bash
# on bob
qudag messenger dark check alice.dark --rpc-port 9090
```

Verified:

```
✓ alice.dark is registered
  Signature: verified
  Peer ID: 12D3KooW…          (alice's App Peer ID)
  Signing key fingerprint: a891d1ca…   (identical to alice's identity output)
  KEM key: ML-KEM-768 (1184 bytes)
  Expires at: …
```

Bob never registered `alice.dark`, so a successful `Signature: verified` proves the
record came over the network and its signature was checked against the key inside it.

---

## 4. Messenger: send and receive over the LAN (Verified)

### 4.1 Add the contact

```bash
# on alice
qudag messenger contacts add bob.dark --rpc-port 9090
```

Verified: `✓ Contact added (keys verified via DHT record signature)`, storing bob's
PeerID, ML-DSA key, ML-KEM key and advertised addresses (addresses are sanitized:
undialable entries dropped, duplicates removed, capped at 8).

`contacts add` resolves the signed DHT record and verifies it — there is no
interactive key exchange round trip. `contacts list` shows the fingerprints; they must
match the other machine's `messenger identity` output.

### 4.2 Send

```bash
# on alice
qudag messenger send bob.dark "hello from the LAN" --rpc-port 9090
```

Verified:

```
✓ Message sent to bob.dark
  Message ID: 3accaf8b-…
  Circuit hops: 12D3KooW…(relay) -> 12D3KooW…(bob)
```

The `Circuit hops:` line is the proof that privacy is real: hop 1 is the **relay**
(intermediate), hop 2 is **bob** (the exit). The relay sees onion cells, never the
plaintext.

### 4.3 Receive and read

```bash
# on bob
qudag messenger inbox --rpc-port 9090
#   Inbox (1):
#     #1  1796224084  alice.dark                unread

qudag messenger read 1 --rpc-port 9090
#   From: alice.dark
#   Time: 1796224084
#   hello from the LAN
#   ✓ Message #1 marked as read
```

`read` decrypts locally with bob's ML-KEM secret key. On disk
(`<data-dir>/messenger/inbox.json`) the message stays an encrypted envelope — the
plaintext is never written.

Inbound handling is off the P2P event loop and processed with up to 4 concurrent
handlers, so a slow unknown-sender DHT lookup cannot stall delivery. If the queue
(256) ever fills, `messenger status` reports `Dropped inbound`.

### 4.4 Telemetry on both sides

```bash
# on bob, after receiving
qudag messenger dht-metrics --rpc-port 9090
#   Domains registered: 1
#   Last resolve: alice.dark (found)      <-- the inbound sender lookup
#   Quorum: 2
```

---

## 5. Prove the relay cannot read your messages (Verified)

On the **relay** machine, grep its log for the plaintext you just sent:

```bash
grep -c "hello from the LAN" ./relay.log      # 0  -> no plaintext on the relay
grep -c "onion relay"        ./relay.log      # 1  -> one admitted circuit
```

Verified relay line (one per circuit, at `info`):

```
INFO … relay_handler.rs: onion relay: circuit 2346992903 accepted from 12D3KooW…(alice)
```

Per-cell forwarding is logged at `debug`, so at the default `info` level you see one
admission line per circuit and no cell contents. The same grep against alice's and
bob's logs also returns 0 — decrypted text is never logged.

What the relay *does* learn: that a circuit exists, and which peer opened it. What it
never learns: the recipient's identity (it is inside the onion layers), the message
content, or the sender's long-term signing key.

---

## 6. DHT address register/resolve (the other inter-node path, Verified)

`address register` creates a **fresh ephemeral** ML-DSA + ML-KEM keypair (not the
messenger identity), publishes the record, and reads it back through a second node
before printing success. Useful as a pure DHT replication check.

```bash
# register via A, using both nodes as peers
qudag address register testservice \
  --peer /ip4/<LAN_IP_A>/tcp/8000/p2p/<A_LOCAL_PEER_ID> \
  --peer /ip4/<LAN_IP_B>/tcp/8000/p2p/<B_LOCAL_PEER_ID>

# resolve from the *other* node only
qudag address resolve testservice.dark \
  --peer /ip4/<LAN_IP_B>/tcp/8000/p2p/<B_LOCAL_PEER_ID>
```

Rules that will bite you:
- **`resolve` requires the `.dark` suffix.** `register` appends it itself.
- **Quorum is 2.** A lone node fails with `QuorumFailed`; the register command's own
  ephemeral node counts as one replica, so pass at least one real `--peer`.
- **Without `--peer` both commands are local-only and in-memory** — the record vanishes
  when the command exits.
- Resolve only counts a **remote** DHT hit.
- The record's service-address field is hardcoded to `127.0.0.1:8080` (the crypto and
  replication are real; the payload shape is fixed). Use the messenger path (§3–§4)
  for real addresses.

---

## 7. Bootstrap server: create one, then join several messenger CLIs (Verified)

`qudag-bootstrap-server` is a **signed peer directory**: an HTTP endpoint whose JSON
responses are signed with ML-DSA, plus its own small libp2p swarm. Nodes pin the
server's public key and **reject unsigned or badly-signed responses** (fail-closed), so
the directory cannot be spoofed by a machine in the middle.

Two things follow from how it is built, and both matter for the recipe:

- The directory lists **only peers that joined the server's p2p port**. A brand-new
  server returns `bootstrap_peers: []`.
- It always also advertises **its own** multiaddr, which is
  `/ip4/0.0.0.0/tcp/<p2p-port>/p2p/<server-peer-id>` — an unspecified address that
  cannot be dialled.

So a fresh server with nobody joined gives a client a list it cannot use: the node
starts ("Successfully retrieved 1 bootstrap peers") and then sits alone. **Seed the
directory by pointing one node at the server's p2p port**, and every later node gets
real, dialable addresses. That is the whole trick, and the steps below are the
verified sequence.

### 7.1 Build and start the server

```bash
cargo build -p qudag-bootstrap-server
target/debug/qudag-bootstrap-server \
  --http-port 8080 --p2p-port 4001 --data-dir ./bsdata
```

| Flag | Default | Meaning |
|---|---|---|
| `--http-port` | `8080` | the signed directory endpoint (`/health`, `/bootstrap`) |
| `--p2p-port` | `4001` | the server's libp2p swarm — **nodes join the directory here** |
| `--data-dir` | `./data` | keys and state; the signing key is generated on first start |
| `--ttl-seconds` | `300` | TTL advertised in `/bootstrap` responses |
| `--bootstrap-mode-threshold` | `10` | while the registry holds fewer than this many peers, `bootstrap_mode` is `true` and **every** connected peer is advertised; at or above it only healthy peers (score ≥ 2) are, and it never switches back |

Keys land in `./bsdata` on first start (`mldsa_signing.key`, `p2p_keypair.bin`, mode
0600). Keep the data dir — a new one means a new signing key and every pinned node
starts rejecting the responses.

### 7.2 Pin the signing key (and read the server's peer id)

```bash
curl -s http://127.0.0.1:8080/health
#   {"status":"waiting_for_peers","peer_count":0,"connected_peers":0,
#    "healthy_peers":0,"bootstrap_mode":true}

KEY=$(curl -s 'http://127.0.0.1:8080/bootstrap?count=5' \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["signing_public_key"])')
SRV=$(curl -s 'http://127.0.0.1:8080/bootstrap?count=5' \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["server_peer_id"])')
```

The key is the full ML-DSA public key as hex (~3.9 KB), not a short fingerprint — keep
it in a variable or a file, not on a command line you retype. `--bootstrap-server-key`
accepts hex or base64.

A virgin server looks like this:

```json
{
  "bootstrap_peers": [],
  "server_multiaddrs": ["/ip4/0.0.0.0/tcp/4001/p2p/12D3KooWAD3…"],
  "peer_count_available": 0,
  "server_peer_id": "12D3KooWAD3…",
  "bootstrap_mode": true,
  "ttl_seconds": 300
}
```

### 7.3 Seed the directory with your relay

Start the relay with **both** the bootstrap server **and** an explicit `--peer` to the
server's *p2p* port (note: `--p2p-port`, not `--http-port`). This one line is what puts
a real address into the directory:

```bash
qudag start --relay --testnet \
  --port 8000 --relay-port 8001 --rpc-port 9090 \
  --data-dir ./data-relay \
  --bootstrap-server http://<BS_HOST>:8080 --bootstrap-server-key "$KEY" \
  --peer /ip4/<BS_HOST>/tcp/4001/p2p/$SRV
```

The directory now advertises the relay's observed address instead of nothing:

```bash
curl -s 'http://127.0.0.1:8080/bootstrap?count=5' | python3 -m json.tool
#   "bootstrap_peers": ["/ip4/192.168.0.16/tcp/18210/p2p/12D3KooWFME…"]
curl -s http://127.0.0.1:8080/health
#   {"status":"bootstrapping","peer_count":2,"connected_peers":2,
#    "healthy_peers":2,"bootstrap_mode":true}
```

(`peer_count` counts the peers that joined the directory — here the relay and a second
node; the server itself is not one of them.) The recorded address is whatever
the server observed for that connection, which can be a LAN IP even when you seeded
over loopback — that is still dialable from any machine that can route to it.

### 7.4 Join the rest of the messenger CLIs

Every other node needs **only** the bootstrap server and the pinned key — no `--peer`:

```bash
# alice
qudag start --port 8000 --relay-port 8001 --rpc-port 19090 \
  --data-dir ./data-alice --advertise-host <LAN_IP_ALICE> \
  --bootstrap-server http://<BS_HOST>:8080 --bootstrap-server-key "$KEY"

# bob
qudag start --port 8000 --relay-port 8001 --rpc-port 19091 \
  --data-dir ./data-bob --advertise-host <LAN_IP_BOB> \
  --bootstrap-server http://<BS_HOST>:8080 --bootstrap-server-key "$KEY"
```

Verified log line on each:

```
Querying bootstrap server 1/1: http://127.0.0.1:8080
Successfully retrieved 2 bootstrap peers from http://127.0.0.1:8080
```

`--bootstrap-server` and `--bootstrap-server-key` are repeatable (run several servers
and pin every key). With no pinned key, every response is rejected and startup aborts;
`--bootstrap-fail-open` is the dev-only opt-out and should never be used on a real
network.

### 7.5 Verify the mesh before messaging

```bash
qudag messenger status --rpc-port 19090      # alice
qudag messenger status --rpc-port 19091      # bob
```

Each client must show **at least 2 connected peers** (the relay and the other client)
before `send` can build a circuit. If a client sees only the relay, add
`--peer /ip4/<other-LAN-IP>/tcp/8000/p2p/<OTHER_LOCAL_PEER_ID>` to it, or restart it —
the directory is read once at startup, so a node started before the relay was seeded
never learns it.

### 7.6 Use the messenger CLI on each node

Every `messenger` command is an RPC call to the node it runs beside, so you select the
node with `--rpc-port` (`--rpc-port` may go before or after the subcommand):

```bash
# each node: create + publish its identity
qudag messenger identity --name alice --rpc-port 19090
qudag messenger identity --name bob   --rpc-port 19091
qudag messenger dark register --rpc-port 19090
qudag messenger dark register --rpc-port 19091

# cross-check the record came over the network and its signature verified
qudag messenger dark check alice.dark --rpc-port 19091

# alice: contact + send
qudag messenger contacts add bob.dark --rpc-port 19090
qudag messenger send bob.dark "hello over bootstrap" --rpc-port 19090

# bob: receive + decrypt
qudag messenger inbox --rpc-port 19091
qudag messenger read 1 --rpc-port 19091
```

Verified end to end on a bootstrap-only mesh (relay seeded, both clients joined via
the directory):

```
✓ alice.dark is registered          (on bob, Signature: verified)
✓ Contact added (keys verified via DHT record signature)
✓ Message sent to bob.dark
  Circuit hops: 12D3KooWFME…(relay) -> 12D3KooWDPv…(bob)
Inbox (1):
  #1  1797235562  alice.dark                unread
From: alice.dark
hello over bootstrap
✓ Message #1 marked as read
```

The TUI works the same way: `target/debug/qudag-tui --rpc-port 19090` talks to alice's
node, `--rpc-port 19091` to bob's. Keys, tabs and the headless `--dump` mode are in
§15.

### 7.7 Single-host variant (all ports on one box)

Give every process its own ports and data dir, and seed the relay over loopback:

```bash
# server
target/debug/qudag-bootstrap-server --http-port 8080 --p2p-port 4001 --data-dir ./scratch/bs
KEY=$(curl -s 'http://127.0.0.1:8080/bootstrap?count=5' \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["signing_public_key"])')
SRV=$(curl -s 'http://127.0.0.1:8080/bootstrap?count=5' \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["server_peer_id"])')

# relay: seeded, so the directory has something real to hand out
qudag start --port 18210 --relay-port 18211 --rpc-port 9091 \
  --data-dir ./scratch/bs-relay --relay --testnet \
  --bootstrap-server http://127.0.0.1:8080 --bootstrap-server-key "$KEY" \
  --peer /ip4/127.0.0.1/tcp/4001/p2p/$SRV

# clients: bootstrap only
qudag start --port 18220 --relay-port 18221 --rpc-port 19091 \
  --data-dir ./scratch/bs-alice \
  --bootstrap-server http://127.0.0.1:8080 --bootstrap-server-key "$KEY"
qudag start --port 18230 --relay-port 18231 --rpc-port 19092 \
  --data-dir ./scratch/bs-bob \
  --bootstrap-server http://127.0.0.1:8080 --bootstrap-server-key "$KEY"
```

Verified: `/bootstrap` returned the relay's real address, `/health` reported
`peer_count: 2`, and the bootstrap-only client listed the relay among its connected
peers. Stop each process by its own PID — `qudag stop` (graceful) is unimplemented and
`stop --force` pgrep-matches unrelated processes.

### 7.8 What the bootstrap server does *not* do

- **It is a directory, not a peer.** Its own advertised multiaddr is `0.0.0.0` and it
  is not a QuDAG node, so it can never be an onion-circuit intermediate. Circuits still
  need a real relay (7.3) plus the recipient.
- **It does not relay traffic or store messages.** Only `.dark` records live in the
  DHT; the server just hands out peer addresses.
- **It does not learn peers by itself.** A node that never dials the server's p2p port
  never appears in `bootstrap_peers`, which is why 7.3 exists.
- **The list is read once at startup.** A node started before the directory was seeded
  will not learn those peers later; restart it or pass `--peer`.
- mDNS is on by default, so on a flat LAN nodes sometimes find each other before the
  bootstrap list matters. That makes bootstrap look optional in a lab and essential
  across VLANs, where multicast does not cross.

---

## 8. Encrypted vault (real, local)

A password-manager-style vault: **AES-256-GCM with an Argon2 KDF**, stored at
`~/.qudag/vault.qdag`. (The ML-KEM/ML-DSA vault layer is present in code but disabled;
`--clipboard` is a stub.) Every operation prompts for the master password
interactively — there is no password flag.

```bash
qudag vault init
qudag vault add github/alice -u alice --generate --length 20 --symbols
qudag vault list -f tree
qudag vault get github/alice --show
qudag vault update github/alice --generate
qudag vault remove github/alice --force
qudag vault generate -l 24 -s -c 5
qudag vault stats
qudag vault export backup.qdag
qudag vault import backup.qdag --merge
qudag vault passwd
```

---

## 9. Quantum-resistant fingerprints (Verified)

```bash
qudag address fingerprint --data "hello qudag"
```

Output: algorithm `ML-DSA + BLAKE3`, 64-byte fingerprint, 3309-byte signature,
1952-byte public key, and `✓ Fingerprint verification: PASSED`. Takes an arbitrary
string via `--data`.

---

## 10. Peer bookkeeping (real, but separate from the running node)

The `peer` commands maintain `~/.qudag/peers.json` and dial with their **own ephemeral
swarm per invocation** — they do not control a running `qudag start` node. Addresses
here are `host:port`, not multiaddrs.

```bash
qudag peer add <LAN_IP_A>:8000
qudag peer list --format json
qudag peer test                      # re-dials every known peer, reports latency
qudag peer export --output mypeers.json
qudag peer import mypeers.json --merge
qudag peer ban <LAN_IP_A>:8000
qudag peer unban <LAN_IP_A>:8000
qudag peer remove <LAN_IP_A>:8000 --force
```

Useful as a LAN reachability checker. To feed peers to a node, use `start --peer` (§2).

---

## 11. Background node lifecycle

```bash
qudag start -b --port 8000 --relay-port 8001 --advertise-host <LAN_IP>
qudag status
qudag logs -n 50 -f
qudag restart
qudag stop --force
```

Caveats:
- `qudag stop` **without** `--force` always errors ("Graceful shutdown not yet
  implemented"). Foreground nodes: Ctrl+C.
- `stop --force` uses `pgrep -f qudag` and can match **unrelated processes** with
  "qudag" in their command line. Prefer killing the specific PID.
- `status` / `logs` only see nodes started with `-b` (PID file `~/.qudag/qudag.pid`).
- The node now really does run a JSON-RPC server, but **only the messenger service is
  mounted**; other RPC-backed commands (§13) still fail.

---

## 12. MCP server (stdio only)

`qudag mcp start` exposes a JSON-RPC MCP server. **Only `--transport stdio` is real**;
`http`/`websocket` are mocks that bind no socket.

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  | qudag mcp start --transport stdio
```

Logs to stderr, JSON-RPC to stdout. Most tools return hardcoded mock data; only
`vault generate` does real work.

---

## 13. What does NOT work — don't waste time here

| Command / feature | Reality |
|---|---|
| `exchange *` | 100% stubs: hardcoded `alice=1000 / bob=500`, fake tx IDs |
| `address shadow` | Prints a random mock `shadow-<hex>.dark` |
| `network stats`, `network test`, `peer stats` | Not served: the node mounts only the messenger service on its RPC server, so these calls fail (method not found / no network manager attached) |
| `stop` (graceful) | Not implemented (§11) |
| `mcp tools` / `mcp resources` / `mcp status` | Hardcoded lists / mock health |
| Group chat, message history sync | Not implemented — one-to-one messages only |
| TUI features beyond messenger | `qudag-tui` (§15) is real for identity/register, contacts, send, inbox/read and the read-only messenger panes; its `exchange`, `network` and dark `revoke` panes are labelled stubs, and there is no vault pane |
| wbpxre features not ported | Ephemeral identity pool, flow-control acks, relay metric counters |
| Root `examples/`, `tests/` | Orphaned dirs, not buildable via cargo |

---

## 14. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `✗ Command error: … Connection refused (os error 111)` on any `messenger` command | The node isn't running, or `--rpc-port` doesn't match the node's. RPC is loopback-only — run the CLI on the node's machine. |
| `Failed to start RPC server on port 9090: … Address already in use (os error 98)` and the node exits | Two nodes on one machine sharing `--rpc-port`. Give each its own (9090 / 19090 / 19091). This failure is intentional: the node refuses to print "started" without messenger RPC. |
| `relay role conflict: existing node keypair at … without the required relay prefix` | You passed `--relay` on a data dir first created as a client. Use a fresh `--data-dir` for relays. |
| `not enough live nodes in directory for intermediates: have 0, need 1` | Fewer than 3 connected nodes. `send` needs relay + recipient (§2). |
| `target peer … is not in the onion directory and no dialable addresses are known` | The recipient's record has no usable address — it never registered, or all addresses were filtered. Re-register on the recipient. |
| `target peer … did not appear in the onion directory within 10 s` | LAN unreachable: firewall closed, wrong `--advertise-host`, or the peer isn't actually connected. Check `messenger status` peer count and `ss -ltn`. |
| `RPC error -32000: dark domain error: Domain not found` on `send` / `contacts add` | Recipient never ran `dark register`, or the record TTL (24 h) expired. |
| `DomainKeyMismatch` on `dark register` | The domain is owned by a different signing key. Choose another `--name`. |
| `QuorumFailed { … quorum: 2 }` on `address register` | Too few DHT replicas. Pass `--peer` for **both** nodes, using the P2P `Local peer ID:`. |
| `✗ Invalid domain format` on `address resolve` | Use `name.dark` — resolve requires the suffix. |
| `✗ … not addressed to …` in a node log | The message was encrypted for a different identity than the node's. Re-create the contact on the sender. |
| `--peer multiaddr … is missing the /p2p/<PeerId> component` | Append `/p2p/<Local peer ID>`. |
| Node aborts at startup with bootstrap errors | Fail-closed: wrong/missing `--bootstrap-server-key`, or server unreachable. |
| `Successfully retrieved 1 bootstrap peers` but the node sees no real peers | That one peer is the server's own `/ip4/0.0.0.0/…` self-advert. Nobody has joined the directory yet — seed it (§7.3). |
| `/bootstrap` returns `"bootstrap_peers": []` | Same cause: the directory only lists peers that dialled the server's **p2p** port. Start the relay with `--peer /ip4/<BS_HOST>/tcp/<p2p-port>/p2p/<server_peer_id>` (§7.3). |
| A node never learns a peer that joined the directory later | The list is read once at startup. Restart the node or pass `--peer` explicitly. |
| Port already in use | Each node on one machine needs unique `--port`, `--relay-port`, `--rpc-port`, `--data-dir`. |
| Want stricter address policy on an untrusted network | `QUDAG_STRICT_PEER_ADDRESSES=1` makes contacts' loopback/private/link-local addresses non-dialable (default keeps them for LAN/single-host runs). |

---

## 15. The TUI (`qudag-tui`) (Verified)

`qudag-tui` is a standalone binary and just **another client of the same loopback RPC**
the CLI uses — same protocol, same state, same node. It does not open the data dir, so
you point it at whichever node you want to drive with `--rpc-port`.

### 15.1 Build and run

```bash
cargo build -p qudag-tui
target/debug/qudag-tui --rpc-port 19090     # alice's node
target/debug/qudag-tui --rpc-port 19091     # bob's node
```

| Flag | Default | Meaning |
|---|---|---|
| `--rpc-host` | `127.0.0.1` | the node binds loopback only, so this rarely changes |
| `--rpc-port` | `9090` | which node to drive |
| `--dump <tab>` | — | headless: print one frame and exit (§15.5) |

It needs a real terminal (crossterm raw mode + alternate screen). One instance drives
one node; run a second instance with the other port to watch both sides.

### 15.2 Keys

| Key | View mode | Edit mode (a field is being typed into) |
|---|---|---|
| `Tab` | next tab | inert |
| `Enter` | start editing the pane's input, or run the action on a read-only pane | submit the action, return to view mode |
| `Esc` | cancel / clear the focused input | clear the field, leave edit mode |
| `r` | refresh the focused pane | types `r` |
| `?` | toggle help overlay | types `?` |
| `q` | quit | types `q` |
| `Up`/`Down` | Contacts: move the list selection | Send/Contacts: switch address ⇄ text (address ⇄ display name) |
| `Delete` | Contacts: remove the selected contact | inert |
| `Ctrl+C` | quit (also on `SIGINT`/`SIGTERM`; the terminal is always restored) | quit |

The split matters: **characters only reach a field while you are editing**, so press
`Enter` first. That is what lets you type `quad.dark` or a message containing `q`
without quitting — in view mode those same letters are globals.

### 15.3 The ten tabs

| Tab | What it does | Source |
|---|---|---|
| `identity` | shows `dark_address`, peer id, key fingerprint; types a name to create `name.dark` | `messenger_identity` |
| `status` | node role, connected peers, circuits, dropped inbound | `messenger_status` (read-only) |
| `contacts` | list with fingerprints; add by address (+ optional display name); `Delete` removes | `messenger_contacts_*` |
| `send` | address + text; shows message id and `circuit_hops` | `messenger_send` |
| `inbox` | oldest first, `from` / timestamp / read flag; **auto-refreshes every 2 s while focused** | `messenger_inbox` |
| `read` | 1-based index → decrypted `plaintext` | `messenger_read` |
| `dht` | domains registered, last resolve, quorum | `messenger_dht_metrics` (read-only) |
| `dark` | registration status, domain check, register (empty domain + `Enter`), revoke warning | `messenger_dark_*` |
| `exchange` | **stub** — no real data source | none |
| `network` | **stub** — the node exposes no real network manager | none |

Fingerprints are shown, never the raw ML-DSA/ML-KEM key arrays.

### 15.4 A session, end to end

Against the mesh from §7 (or the `--peer` mesh from §2):

1. **identity** — `Tab` to it, type `alice`, `Enter`. Creates and persists `alice.dark`.
2. **dark** — `Enter` with an empty domain registers; the pane then **re-reads**
   `messenger_dark_status` and reports what the node actually says (`registered: yes`),
   even if the register call itself returned `QuorumFailed`.
3. **contacts** — `Enter`, type `bob.dark`, `Enter` (keys are resolved and
   signature-verified). `Up`/`Down` select a row, `Delete` removes it.
4. **send** — `Enter`, type `bob.dark`, `Down`, type the message, `Enter`. The result
   line shows the message id and the circuit hops (relay → recipient).
5. **inbox / read** — on the other instance, `Tab` to `inbox` and leave it focused; it
   polls every 2 s. `Tab` to `read`, type `1`, `Enter` to decrypt the first message.

One gotcha that is by design: **switching tabs does not fetch**. A pane loads on `r`
or when its own action runs, so press `r` after switching if the pane still says
"no … loaded yet".

### 15.5 Headless (`--dump`)

```bash
target/debug/qudag-tui --dump identity --rpc-port 19090
target/debug/qudag-tui --dump inbox    --rpc-port 19091
```

Renders one 100×30 frame to stdout and exits 0 — no TTY, scriptable, and safe with no
node running (the frame shows `node not listening on 127.0.0.1:<port>`). It issues at
most one RPC for the pane it renders; the stub tabs issue none.

### 15.6 Limits

- One node per instance; there is no multi-node view.
- The node rate-limits **60 requests/minute per IP** and silently drops the socket when
  exceeded. The TUI keeps a 50/60 s client budget and refuses further calls with a
  "rate-limit budget" note; inbox polling alone is 30/min.
- `exchange`, `network` and dark `revoke` are deliberately stubs (see §13).
- It is a client only: if the node is down, the status line says so and nothing else
  happens — no retries on `send` or `dark register` (double delivery is worse than a
  visible error).

---

## 16. Suggested 30-minute LAN test session

1. **Build** (§1) on all three machines.
2. **Open ports** 8000/tcp and 8001/tcp (§2.2).
3. **Start the relay** with `--relay --testnet --advertise-host <LAN_IP_RELAY>` on a
   fresh data dir; note its `Local peer ID:`; confirm `Node role: relay` (§2.3).
4. **Start alice and bob** with `--advertise-host <own LAN IP>` and
   `--peer /ip4/<LAN_IP_RELAY>/tcp/8000/p2p/<RELAY>`; confirm each sees **2** connected
   peers (§2.4–§2.5).
5. **Identities:** `messenger identity --name alice` / `--name bob` (§3.1).
6. **Register:** `messenger dark register` on both; re-run once to see
   `✓ already registered` (§3.2).
7. **Cross-resolve:** on bob, `messenger dark check alice.dark` → `Signature: verified`
   and a fingerprint matching alice's identity (§3.3). *The DHT works over the LAN.*
8. **Contact:** on alice, `messenger contacts add bob.dark` (§4.1).
9. **Send:** `messenger send bob.dark "hello from the LAN"` → note the
   `Circuit hops: <relay> -> <bob>` line (§4.2).
10. **Receive:** on bob, `messenger inbox` then `messenger read 1` → the exact plaintext,
    marked read; `dht-metrics` shows `Last resolve: alice.dark (found)` (§4.3–§4.4).
11. **Privacy proof:** on the relay, `grep -c "hello from the LAN" relay.log` → `0`,
    and `grep -c "onion relay" relay.log` → `1` (§5).
12. **Optional:** DHT `address register`/`resolve` across nodes (§6); bootstrap server
    with a pinned key (§7); `vault init` + `vault add demo/me --generate` (§8);
    `address fingerprint --data test` (§9).
13. **Reset:** Ctrl+C all nodes; `rm -rf ./data-* ./bsdata` to start clean.
