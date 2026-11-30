//! Protocol v2 onion cell tests: 2048-byte cell codec, fragmentation, and
//! 1 MiB message-size enforcement (Phase 3a).

use qudag_network::onion::*;

#[test]
fn test_cell_encode_decode_2048_roundtrip() {
    let cell = Cell::new(42, CellCommand::Relay, vec![1, 2, 3, 4, 5]).unwrap();

    let encoded = cell.encode();
    assert_eq!(encoded.len(), CELL_SIZE, "encoded cell must be exactly 2048 bytes");

    let decoded = Cell::decode(&encoded).unwrap();
    assert_eq!(decoded.circuit_id, 42);
    assert_eq!(decoded.command, CellCommand::Relay);
    // The payload is zero-padded out to CELL_PAYLOAD_SIZE
    assert_eq!(decoded.payload.len(), CELL_PAYLOAD_SIZE);
    assert_eq!(&decoded.payload[..5], &[1, 2, 3, 4, 5]);
}

#[test]
fn test_cell_size_enforced_2048() {
    let cell = Cell::new(7, CellCommand::Relay, vec![0u8; 8]).unwrap();
    let encoded = cell.encode();
    assert_eq!(encoded.len(), CELL_SIZE);

    // 2047 bytes: rejected
    let err = Cell::decode(&encoded[..2047]).unwrap_err();
    assert!(
        matches!(err, CellError::InvalidFormat(_)),
        "2047-byte input must be rejected, got {:?}",
        err
    );

    // 2049 bytes: rejected
    let mut too_long = encoded.clone();
    too_long.push(0);
    let err = Cell::decode(&too_long).unwrap_err();
    assert!(
        matches!(err, CellError::InvalidFormat(_)),
        "2049-byte input must be rejected, got {:?}",
        err
    );

    // Exactly 2048 bytes: accepted
    assert!(Cell::decode(&encoded).is_ok());
}

#[tokio::test]
async fn test_fragment_reassemble_roundtrip_oversize() {
    // 4000 bytes: above the 1885-byte single-cell threshold, below 1 MiB
    let data = vec![0xAB; 4000];

    let fragmenter = MessageFragmenter::new();
    let plan = fragmenter.fragment_message(&data).unwrap();

    assert_eq!(plan.total_size, data.len() as u32);
    assert!(plan.total_fragments > 1, "oversize payload must fragment into multiple cells");

    let reassembler = MessageReassembler::new();
    let mut reassembled: Option<Vec<u8>> = None;

    for fragment in &plan.fragments {
        let result = reassembler
            .insert_fragment(
                fragment.fragment_type.clone(),
                plan.message_id,
                fragment.sequence,
                fragment.data.clone(),
                1, // circuit_id
                fragment.total_fragments,
                fragment.total_size,
                fragment.checksum,
            )
            .await
            .unwrap();

        if let InsertResult::Complete { message_data, .. } = result {
            reassembled = Some(message_data);
        }
    }

    assert_eq!(
        reassembled,
        Some(data),
        "fragmented payload must reassemble byte-identically"
    );
}

#[test]
fn test_max_message_size_1mb_enforced() {
    let data = vec![0xC3; MAX_MESSAGE_SIZE + 1];

    let fragmenter = MessageFragmenter::new();
    let err = fragmenter.fragment_message(&data).unwrap_err();

    assert!(
        matches!(err, OnionError::MessageTooLarge { size, max_size } if size == MAX_MESSAGE_SIZE + 1 && max_size == MAX_MESSAGE_SIZE),
        "message > 1 MiB must be rejected with MessageTooLarge, got {:?}",
        err
    );
}

#[tokio::test]
async fn test_reassembler_rejects_invalid_sequence_and_byte_budget() {
    let reassembler = MessageReassembler::new();
    let message_id = MessageId::new();

    // Begin fragment: 40 bytes of a 120-byte, 3-fragment message.
    let result = reassembler
        .insert_fragment(
            FragmentType::Begin,
            message_id,
            0,
            vec![0xA1; 40],
            1,
            Some(3),
            Some(120),
            None,
        )
        .await
        .unwrap();
    assert!(matches!(result, InsertResult::Buffered { .. }));

    // A sequence >= total_fragments must be rejected outright.
    let err = reassembler
        .insert_fragment(
            FragmentType::Middle,
            message_id,
            3,
            vec![0xA2; 10],
            1,
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, ReassemblyError::InvalidSequence(3)),
        "sequence >= total_fragments must be rejected, got {:?}",
        err
    );

    // Fill to 80 of the 120 declared bytes: still within budget.
    let result = reassembler
        .insert_fragment(
            FragmentType::Middle,
            message_id,
            1,
            vec![0xA3; 40],
            1,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(matches!(result, InsertResult::Buffered { .. }));

    // 80 + 60 = 140 > the 120 bytes the Begin fragment declared: rejected,
    // so a sender cannot push unbounded bytes into one message id.
    let err = reassembler
        .insert_fragment(
            FragmentType::Middle,
            message_id,
            2,
            vec![0xA4; 60],
            1,
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, ReassemblyError::TotalSizeMismatch { .. }),
        "a byte total beyond the declared total_size must be rejected, got {:?}",
        err
    );
}
