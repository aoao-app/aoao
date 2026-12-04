//! The advertised address must be built from configuration: it carries the
//! published (external) addresses even before any path exists, and never leaks
//! a wildcard bind. Relay mode is off: the architecture has no relay.

use ao_transport::{
    advertised_addr, bind_client, bind_server, decode_addr, encode_addr, secret_key, ALPN_SESSION,
};

#[tokio::test]
async fn advertised_address_carries_external_addresses() {
    let secret = secret_key(&[7u8; 32]);
    let ep = bind_client(secret).await.unwrap();

    let external: Vec<std::net::SocketAddr> = vec!["203.0.113.7:7000".parse().unwrap()];
    let addr = advertised_addr(&ep, &external).unwrap();
    let bytes = encode_addr(&addr);
    let decoded = decode_addr(&bytes).unwrap();

    assert_eq!(
        decoded.relay_urls().count(),
        0,
        "no relay URL may be advertised"
    );
    assert!(
        decoded
            .ip_addrs()
            .any(|a| a == &"203.0.113.7:7000".parse::<std::net::SocketAddr>().unwrap()),
        "external address must be advertised: {:?}",
        std::str::from_utf8(&bytes[32..])
    );

    ep.close().await;
}

/// A wildcard bind is not dialable; it must not appear in credentials.
#[tokio::test]
async fn advertised_address_skips_wildcard_bind() {
    let secret = secret_key(&[8u8; 32]);
    let ep = bind_server(
        secret,
        &[ALPN_SESSION],
        Some("0.0.0.0:7000".parse().unwrap()),
    )
    .await
    .unwrap();

    let addr = advertised_addr(&ep, &[]).unwrap();
    assert!(
        addr.ip_addrs().all(|a| !a.ip().is_unspecified()),
        "wildcard socket leaked into the advertised address: {:?}",
        addr.ip_addrs().collect::<Vec<_>>()
    );

    ep.close().await;
}
