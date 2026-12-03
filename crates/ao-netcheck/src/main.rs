//! ao-netcheck: prove a real QUIC path between two pods.
//!
//! Server:   ao-netcheck server
//! Client:   ao-netcheck client <endpoint-id-hex> <ip:port>
//!
//! The exchange is one §2.4 frame over ao/session/0. No relay, direct address
//! only — exactly what M1 needs before relay policy is decided.

use std::net::SocketAddr;

use ao_transport::{
    bind_client, bind_server, connect, read_frame, secret_key, write_frame, ALPN_SESSION,
};
use iroh::{EndpointAddr, PublicKey, TransportAddr};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("server") => server().await,
        Some("client") => {
            let id = hex32(args.get(2).expect("endpoint id hex"))?;
            let addr: SocketAddr = args.get(3).expect("ip:port").parse()?;
            client(id, addr).await
        }
        _ => {
            eprintln!("usage: ao-netcheck server | client <id-hex> <ip:port>");
            std::process::exit(2);
        }
    }
}

async fn server() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let ep = bind_server(secret_key(&[7; 32]), &[ALPN_SESSION], None, &[]).await?;
    let id = ep.id();
    println!("endpoint_id={}", hex(id.as_bytes()));
    for addr in ep.addr().ip_addrs() {
        println!("listen={addr}");
    }

    while let Some(incoming) = ep.accept().await {
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else { return };
            let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                return;
            };
            if let Ok(msg) = read_frame(&mut recv, 4096).await {
                let _ = write_frame(&mut send, &msg).await;
                let _ = send.finish();
            }
            let _ = conn.closed().await;
        });
    }
    Ok(())
}

async fn client(
    id: [u8; 32],
    addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let ep = bind_client(secret_key(&[8; 32]), &[]).await?;
    let peer = PublicKey::from_bytes(&id)?;
    let target = EndpointAddr::from_parts(peer, [TransportAddr::Ip(addr)]);
    let conn = connect(&ep, target, ALPN_SESSION).await?;
    let (mut send, mut recv) = conn.open_bi().await?;
    write_frame(&mut send, b"ping").await?;
    send.finish()?;
    let echo = read_frame(&mut recv, 4096).await?;
    conn.close(0u32.into(), b"done");
    ep.close().await;
    if echo == b"ping" {
        println!("echo=ok bytes={}", echo.len());
        Ok(())
    } else {
        Err(format!("unexpected echo: {echo:?}").into())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex32(s: &str) -> Result<[u8; 32], Box<dyn std::error::Error + Send + Sync>> {
    if s.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", s.len()).into());
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    Ok(out)
}
