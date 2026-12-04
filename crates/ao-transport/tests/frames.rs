//! The HTTP entry (§2.2) carries the same §2.4 frames; only the framing into
//! a request body is new.

#[test]
fn frames_round_trip_through_an_http_body() {
    let frames = vec![vec![1u8, 2, 3], vec![4u8; 100], Vec::new()];
    let body = ao_transport::encode_frames(&frames);
    assert_eq!(
        ao_transport::decode_frames(&body, ao_transport::MAX_FRAME).unwrap(),
        frames
    );
}

#[test]
fn truncated_or_oversized_bodies_are_rejected() {
    // header says 5 bytes, body has 1
    assert!(ao_transport::decode_frames(&[0, 0, 0, 5, 1], ao_transport::MAX_FRAME).is_err());
    // partial header
    assert!(ao_transport::decode_frames(&[0, 0], ao_transport::MAX_FRAME).is_err());
    // length above the cap
    let mut body = vec![0xff, 0xff, 0xff, 0xff];
    body.extend_from_slice(&[0; 8]);
    assert!(ao_transport::decode_frames(&body, 1024).is_err());
}
