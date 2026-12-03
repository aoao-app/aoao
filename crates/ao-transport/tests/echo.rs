//! P0: two real QUIC endpoints exchange one §2.4 frame over ao/session/0.
//!
//! Uses `presets::Minimal`: no relay, no discovery, connect by EndpointAddr
//! with direct addresses. That is what the cluster pods will use.

use ao_transport::{
    bind_client, bind_server, connect, read_frame, secret_key, write_frame, ALPN_SESSION,
};

#[tokio::test]
async fn two_endpoints_exchange_a_frame() {
    let server = bind_server(secret_key(&[7; 32]), &[ALPN_SESSION], None, &[])
        .await
        .unwrap();
    let addr = server.addr();
    assert!(!addr.ip_addrs().collect::<Vec<_>>().is_empty());

    let accept = tokio::spawn(async move {
        let incoming = server.accept().await.unwrap();
        let conn = incoming.await.unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let msg = read_frame(&mut recv, 1024).await.unwrap();
        write_frame(&mut send, &msg).await.unwrap();
        send.finish().unwrap();
        conn.closed().await;
        server.close().await;
    });

    let client = bind_client(secret_key(&[8; 32]), &[]).await.unwrap();
    let conn = connect(&client, addr, ALPN_SESSION).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_frame(&mut send, b"ping").await.unwrap();
    send.finish().unwrap();
    let echoed = read_frame(&mut recv, 1024).await.unwrap();
    assert_eq!(echoed, b"ping");
    conn.close(0u32.into(), b"done");
    client.close().await;
    accept.await.unwrap();
}
