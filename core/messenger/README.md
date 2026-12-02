# qudag-messenger

QuDAG messenger core: quantum-resistant identity, envelope crypto, and
JSON-persisted message/contacts stores.

- **Identity** (`identity.rs`): dark address + ML-DSA-65 signing keypair +
  ML-KEM-768 keypair, persisted atomically (mode 0600) as
  `<data_dir>/messenger/identity.json`.
- **Crypto** (`crypto.rs`): ML-KEM-768 key encapsulation + ChaCha20-Poly1305
  AEAD envelopes, plus ML-DSA-65 signing/verification.
- **Messages** (`message.rs`): inbox/outbox queues persisted as pretty JSON
  with atomic 0600 writes.
- **Contacts** (`contacts.rs`): known peers with verified public keys,
  persisted as pretty JSON.
