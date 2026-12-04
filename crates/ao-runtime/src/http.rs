//! Plaintext HTTP entry and client (§2.2).
//!
//! The HTTP entry carries exactly the same §2.4 frames as the QUIC path: one
//! hello frame followed by one or more request frames, length-prefixed into a
//! single POST body. TLS is terminated by the HTTPS reverse proxy in front of
//! this port (Ingress controller, nginx, Caddy, …);
//! the access point never holds a public certificate.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use ao_core::identity::DeviceCert;
use ao_transport::{decode_frames, encode_frames, MAX_FRAME};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};

use crate::iroh::IrohAp;
use crate::transport::{
    hello_bytes, parse_peer_reply, parse_pull_ack_reply, parse_pull_reply, parse_push_reply,
    parse_room_ack, RoomAck, Wire,
};
use crate::wire::{Frame, PeerQuery, Pull, PullAck, Push, RoomPull, RoomPush};

/// Start the HTTP entry and return the address it bound (port 0 gets a real
/// port back). Same `handle_request` path as the QUIC server.
pub fn spawn_http(addr: SocketAddr, ap: Arc<IrohAp>) -> io::Result<SocketAddr> {
    let listener = std::net::TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let local = listener.local_addr()?;
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("ao: http runtime: {e}");
                return;
            }
        };
        rt.block_on(async move {
            let listener = match tokio::net::TcpListener::from_std(listener) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("ao: http listener: {e}");
                    return;
                }
            };
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(x) => x,
                    Err(_) => continue,
                };
                let io = TokioIo::new(stream);
                let ap = ap.clone();
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |req| {
                        let ap = ap.clone();
                        async move { handle_http(req, ap).await }
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                });
            }
        });
    });
    Ok(local)
}

async fn handle_http(
    req: Request<Incoming>,
    ap: Arc<IrohAp>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if req.method() != Method::POST {
        return Ok(Response::builder()
            .status(hyper::StatusCode::METHOD_NOT_ALLOWED)
            .body(Full::new(Bytes::new()))
            .unwrap());
    }
    let body = match req.into_body().collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => Bytes::new(),
    };
    let out = ap.handle_frames(&body);
    Ok(Response::builder()
        .status(hyper::StatusCode::OK)
        .header(hyper::header::CONTENT_TYPE, "application/aoao")
        .body(Full::new(Bytes::from(out)))
        .unwrap())
}

/// Client-side HTTP wire. `endpoint` is the access point's HTTP URL (the
/// `http` field of its endpoint hint), not an iroh endpoint id.
type HttpClient = hyper_util::client::legacy::Client<
    hyper_util::client::legacy::connect::HttpConnector,
    Full<Bytes>,
>;

pub struct HttpWire {
    rt: tokio::runtime::Runtime,
    client: HttpClient,
}

impl HttpWire {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            rt: tokio::runtime::Runtime::new()?,
            client: hyper_util::client::legacy::Client::builder(TokioExecutor::new()).build_http(),
        })
    }

    fn post(&self, endpoint: &[u8], frames: Vec<Vec<u8>>) -> io::Result<Vec<Vec<u8>>> {
        let url = std::str::from_utf8(endpoint)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "http endpoint"))?
            .to_string();
        let body = encode_frames(&frames);
        self.rt.block_on(async move {
            let req = Request::post(&url)
                .header(hyper::header::CONTENT_TYPE, "application/aoao")
                .body(Full::new(Bytes::from(body)))
                .map_err(io::Error::other)?;
            let resp = self.client.request(req).await.map_err(io::Error::other)?;
            let bytes = resp
                .into_body()
                .collect()
                .await
                .map_err(io::Error::other)?
                .to_bytes();
            decode_frames(&bytes, MAX_FRAME).map_err(io::Error::other)
        })
    }

    fn exchange(&self, endpoint: &[u8], cert: &DeviceCert, request: &Frame) -> io::Result<Frame> {
        let request = request
            .encode()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame"))?;
        let reply = self.post(endpoint, vec![hello_bytes(cert)?, request])?;
        let first = reply
            .first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty reply"))?;
        Frame::decode(first).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))
    }
}

impl Wire for HttpWire {
    fn push(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        push: &Push,
    ) -> io::Result<(bool, Option<Vec<u8>>)> {
        let frame = push
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "push"))?;
        parse_push_reply(&self.exchange(endpoint, cert, &frame)?)
    }

    fn pull(&self, endpoint: &[u8], cert: &DeviceCert, pull: &Pull) -> io::Result<Vec<Vec<u8>>> {
        let frame = pull
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pull"))?;
        parse_pull_reply(&self.exchange(endpoint, cert, &frame)?)
    }

    fn pull_ack(&self, endpoint: &[u8], cert: &DeviceCert, ack: &PullAck) -> io::Result<u64> {
        let frame = ack
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pull ack"))?;
        parse_pull_ack_reply(&self.exchange(endpoint, cert, &frame)?)
    }

    fn room_push(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        push: &RoomPush,
    ) -> io::Result<RoomAck> {
        let frame = push
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room push"))?;
        parse_room_ack(&self.exchange(endpoint, cert, &frame)?)
    }

    fn room_pull(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        pull: &RoomPull,
    ) -> io::Result<Vec<Vec<u8>>> {
        let frame = pull
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room pull"))?;
        parse_pull_reply(&self.exchange(endpoint, cert, &frame)?)
    }

    fn peer_query(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        query: &PeerQuery,
    ) -> io::Result<bool> {
        let frame = query
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "peer query"))?;
        parse_peer_reply(&self.exchange(endpoint, cert, &frame)?)
    }
}
/// Routes each request by endpoint form: a text URL goes to the HTTP entry
/// (§2.2), anything else to the QUIC wire. A client that holds both hint forms
/// can use one wire and still try every path.
pub struct RoutingWire {
    iroh: crate::iroh::IrohWire,
    http: HttpWire,
}

impl RoutingWire {
    pub fn new(secret: &ed25519_dalek::SigningKey) -> io::Result<Self> {
        Ok(Self {
            iroh: crate::iroh::IrohWire::new(secret)?,
            http: HttpWire::new()?,
        })
    }

    fn is_http(endpoint: &[u8]) -> bool {
        std::str::from_utf8(endpoint)
            .map(|s| s.starts_with("http://") || s.starts_with("https://"))
            .unwrap_or(false)
    }
}

impl Wire for RoutingWire {
    fn push(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        push: &Push,
    ) -> io::Result<(bool, Option<Vec<u8>>)> {
        if Self::is_http(endpoint) {
            self.http.push(endpoint, cert, push)
        } else {
            self.iroh.push(endpoint, cert, push)
        }
    }

    fn pull(&self, endpoint: &[u8], cert: &DeviceCert, pull: &Pull) -> io::Result<Vec<Vec<u8>>> {
        if Self::is_http(endpoint) {
            self.http.pull(endpoint, cert, pull)
        } else {
            self.iroh.pull(endpoint, cert, pull)
        }
    }

    fn pull_ack(&self, endpoint: &[u8], cert: &DeviceCert, ack: &PullAck) -> io::Result<u64> {
        if Self::is_http(endpoint) {
            self.http.pull_ack(endpoint, cert, ack)
        } else {
            self.iroh.pull_ack(endpoint, cert, ack)
        }
    }

    fn room_push(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        push: &RoomPush,
    ) -> io::Result<RoomAck> {
        if Self::is_http(endpoint) {
            self.http.room_push(endpoint, cert, push)
        } else {
            self.iroh.room_push(endpoint, cert, push)
        }
    }

    fn room_pull(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        pull: &RoomPull,
    ) -> io::Result<Vec<Vec<u8>>> {
        if Self::is_http(endpoint) {
            self.http.room_pull(endpoint, cert, pull)
        } else {
            self.iroh.room_pull(endpoint, cert, pull)
        }
    }

    fn peer_query(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        query: &PeerQuery,
    ) -> io::Result<bool> {
        if Self::is_http(endpoint) {
            self.http.peer_query(endpoint, cert, query)
        } else {
            self.iroh.peer_query(endpoint, cert, query)
        }
    }
}
