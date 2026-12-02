//! Message store: inbox and outbox queues persisted as pretty JSON with
//! atomic 0600 writes under `<data_dir>/messenger/`.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::fsutil;
use crate::{epoch_secs, MESSENGER_DIR, MessengerError, Result};

/// Name of the persisted inbox queue.
pub const INBOX_FILE: &str = "inbox.json";

/// Name of the persisted outbox queue.
pub const OUTBOX_FILE: &str = "outbox.json";

/// A messenger message.
///
/// `content` is a bincode-serialized [`crate::EncryptedEnvelope`]; `signature`
/// is the sender's ML-DSA signature over the length-prefixed canonical tuple
/// `from_address ‖ to_address ‖ id ‖ timestamp ‖ content`
/// (see [`Message::signing_input`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    /// Unique message ID (uuid v4).
    pub id: String,
    /// Sender's dark address (the actual sender, embedded in the envelope).
    pub from_address: String,
    /// Recipient's dark address.
    pub to_address: String,
    /// bincode-serialized encrypted envelope.
    pub content: Vec<u8>,
    /// Message timestamp, epoch seconds.
    pub timestamp: i64,
    /// ML-DSA signature over [`Message::signing_input`] (the length-prefixed
    /// canonical tuple above), not over `content` alone.
    pub signature: Vec<u8>,
    /// Whether the message has been read (inbox only).
    #[serde(default)]
    pub read: bool,
    /// When the message was read, epoch seconds.
    pub read_at: Option<i64>,
}

impl Message {
    /// Create a new message with a fresh uuid v4 and the current timestamp.
    pub fn new(from_address: String, to_address: String, content: Vec<u8>, signature: Vec<u8>) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            from_address,
            to_address,
            content,
            timestamp: epoch_secs(),
            signature,
            read: false,
            read_at: None,
        }
    }

    /// The ML-DSA signing input: the length-prefixed canonical tuple
    /// `from_address ‖ to_address ‖ id ‖ timestamp ‖ content`.
    ///
    /// Every variable-length field is prefixed with its byte length (u64 LE);
    /// `timestamp` is a fixed-width i64 LE. Signer and verifier must use this
    /// exact encoding.
    pub fn signing_input(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let push = |out: &mut Vec<u8>, bytes: &[u8]| {
            out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            out.extend_from_slice(bytes);
        };
        push(&mut out, self.from_address.as_bytes());
        push(&mut out, self.to_address.as_bytes());
        push(&mut out, self.id.as_bytes());
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        push(&mut out, &self.content);
        out
    }

    /// Mark the message as read with the current timestamp.
    pub fn mark_read(&mut self) {
        self.read = true;
        self.read_at = Some(epoch_secs());
    }
}

/// Inbox/outbox message store.
///
/// Both queues are held in memory under a `tokio::sync::RwLock` and persisted
/// as pretty JSON (`inbox.json` / `outbox.json`) on every mutation.
pub struct MessageStore {
    inbox: Arc<RwLock<VecDeque<Message>>>,
    outbox: Arc<RwLock<VecDeque<Message>>>,
    dir: PathBuf,
}

impl MessageStore {
    /// Open (or initialize) the message store under `<data_dir>/messenger/`.
    pub async fn new(data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join(MESSENGER_DIR);
        std::fs::create_dir_all(&dir)?;
        let inbox = Self::load_queue(&dir.join(INBOX_FILE))?;
        let outbox = Self::load_queue(&dir.join(OUTBOX_FILE))?;
        Ok(Self {
            inbox: Arc::new(RwLock::new(inbox)),
            outbox: Arc::new(RwLock::new(outbox)),
            dir,
        })
    }

    fn load_queue(path: &Path) -> Result<VecDeque<Message>> {
        match std::fs::read(path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(VecDeque::new()),
            Err(e) => Err(MessengerError::Io(e)),
        }
    }

    fn save_queue(&self, file_name: &str, queue: &VecDeque<Message>) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(queue)?;
        fsutil::atomic_replace(&self.dir, file_name, &bytes)?;
        Ok(())
    }

    /// Append a message to the inbox and persist.
    ///
    /// Rejects a `message.id` already present: replayed cells must not
    /// duplicate inbox entries or re-stamp ids.
    pub async fn add_inbox(&self, message: Message) -> Result<()> {
        let mut inbox = self.inbox.write().await;
        if inbox.iter().any(|m| m.id == message.id) {
            return Err(MessengerError::DuplicateMessage(message.id));
        }
        inbox.push_back(message);
        self.save_queue(INBOX_FILE, &inbox)
    }

    /// Append a message to the outbox and persist.
    pub async fn add_outbox(&self, message: Message) -> Result<()> {
        let mut outbox = self.outbox.write().await;
        outbox.push_back(message);
        self.save_queue(OUTBOX_FILE, &outbox)
    }

    /// List inbox messages, oldest first.
    pub async fn list_inbox(&self) -> Vec<Message> {
        self.inbox.read().await.iter().cloned().collect()
    }

    /// List outbox messages, oldest first.
    pub async fn list_outbox(&self) -> Vec<Message> {
        self.outbox.read().await.iter().cloned().collect()
    }

    /// Get an inbox message by 1-based position.
    pub async fn get_inbox(&self, index: usize) -> Option<Message> {
        if index == 0 {
            return None;
        }
        self.inbox.read().await.get(index - 1).cloned()
    }

    /// Number of unread inbox messages.
    pub async fn unread_count(&self) -> usize {
        self.inbox.read().await.iter().filter(|m| !m.read).count()
    }

    /// Mark the inbox message at 1-based `index` as read and persist.
    pub async fn mark_read(&self, index: usize) -> Result<()> {
        let mut inbox = self.inbox.write().await;
        let msg = inbox
            .get_mut(index.checked_sub(1).ok_or(MessengerError::MessageNotFound(index))?)
            .ok_or(MessengerError::MessageNotFound(index))?;
        msg.mark_read();
        self.save_queue(INBOX_FILE, &inbox)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{EncryptedEnvelope, MessengerCrypto};
    use qudag_crypto::ml_kem::MlKem768;

    fn test_message(from: &str, to: &str) -> Message {
        Message::new(from.to_string(), to.to_string(), b"envelope-bytes".to_vec(), vec![1, 2, 3])
    }

    #[tokio::test]
    async fn message_store_roundtrip_and_mark_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = MessageStore::new(dir.path()).await.expect("open");
        assert_eq!(store.unread_count().await, 0);

        let m1 = test_message("alice.dark", "bob.dark");
        let m2 = test_message("carol.dark", "bob.dark");
        store.add_inbox(m1.clone()).await.expect("add m1");
        store.add_inbox(m2.clone()).await.expect("add m2");
        store
            .add_outbox(test_message("bob.dark", "alice.dark"))
            .await
            .expect("add outbox");

        assert_eq!(store.list_inbox().await.len(), 2);
        assert_eq!(store.unread_count().await, 2);
        assert_eq!(store.get_inbox(1).await.expect("get 1").id, m1.id);
        assert_eq!(store.get_inbox(2).await.expect("get 2").id, m2.id);
        assert!(store.get_inbox(0).await.is_none());
        assert!(store.get_inbox(3).await.is_none());

        store.mark_read(1).await.expect("mark read");
        assert_eq!(store.unread_count().await, 1);
        let read = store.get_inbox(1).await.expect("get 1");
        assert!(read.read);
        assert!(read.read_at.is_some());
        assert!(!store.list_inbox().await[1].read);

        // Reopen: everything persists, including the read marker.
        let reloaded = MessageStore::new(dir.path()).await.expect("reopen");
        let inbox = reloaded.list_inbox().await;
        assert_eq!(inbox.len(), 2);
        assert_eq!(inbox[0].id, m1.id);
        assert!(inbox[0].read);
        assert!(!inbox[1].read);
        assert_eq!(reloaded.unread_count().await, 1);
        assert_eq!(reloaded.list_outbox().await.len(), 1);
    }

    #[tokio::test]
    async fn message_store_mark_read_bad_index() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = MessageStore::new(dir.path()).await.expect("open");
        assert!(store.mark_read(0).await.is_err());
        assert!(store.mark_read(1).await.is_err());
    }

    #[tokio::test]
    async fn message_content_carries_decrypted_envelope() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (pk, sk) = MlKem768::keygen().expect("keygen");
        let envelope = MessengerCrypto::encrypt(&pk, b"hello over the wire").expect("encrypt");
        let content = bincode::serialize(&envelope).expect("bincode");
        let msg = Message::new("alice.dark".into(), "bob.dark".into(), content, vec![9]);
        let store = MessageStore::new(dir.path()).await.expect("open");
        store.add_inbox(msg).await.expect("add");

        let stored = store.get_inbox(1).await.expect("get");
        let decoded: EncryptedEnvelope = bincode::deserialize(&stored.content).expect("bincode");
        let plaintext = MessengerCrypto::decrypt(&decoded, &sk).expect("decrypt");
        assert_eq!(plaintext, b"hello over the wire");
    }
}
