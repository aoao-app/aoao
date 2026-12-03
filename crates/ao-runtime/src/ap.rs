//! TCP server around [`ApCore`]. Same framing and rules as the iroh server.

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use ao_core::credentials::{Attachment, Redirect};
use ao_core::home::AttachmentError;
use ao_core::identity::DeviceCert;
use ed25519_dalek::SigningKey;

use crate::ap_core::{error_frame, ApCore};
use crate::net::{read_frame, write_frame};
use crate::wire::{self, Frame, Hello, Pull, Push};

pub struct ApHandle {
    pub ap_id: [u8; 32],
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    core: Arc<Mutex<ApCore>>,
    join: Option<JoinHandle<()>>,
}

impl ApHandle {
    pub fn attach(&self, att: &Attachment) -> Result<(), AttachmentError> {
        let mut c = self.core.lock().unwrap_or_else(|e| e.into_inner());
        let ap_id = self.ap_id;
        c.attach(att, &ap_id)
    }

    pub fn leave_redirect(&self, r: &Redirect) -> Result<(), AttachmentError> {
        let mut c = self.core.lock().unwrap_or_else(|e| e.into_inner());
        c.leave_redirect(r)
    }

    pub fn drop_attachment(&self, member: &[u8; 32]) {
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drop_attachment(member);
    }

    pub fn inbox_len(&self, member: &[u8; 32]) -> usize {
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .inbox_len(member)
    }

    /// Stop accepting; the address becomes unreachable (connection refused).
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }

    /// Import pre-placed ownership credentials (deployment convenience).
    ///
    /// Entries addressed to another access point are skipped, so one bundle can
    /// be mounted by every access point in the deployment.
    pub fn attach_file(&self, path: &Path) -> io::Result<usize> {
        let list = load_attachments(path)?;
        let mut imported = 0;
        for att in &list {
            if att.ap_id != self.ap_id {
                continue;
            }
            let mut c = self.core.lock().unwrap_or_else(|e| e.into_inner());
            c.attach(att, &self.ap_id)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            imported += 1;
        }
        Ok(imported)
    }
}

/// Read a CBOR array of encoded [`Attachment`] values.
pub fn load_attachments(path: &Path) -> io::Result<Vec<Attachment>> {
    let bytes = std::fs::read(path)?;
    let value = ao_core::cbor::decode(&bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let list = value.as_array().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "attachment file: not an array")
    })?;
    let mut out = Vec::with_capacity(list.len());
    for entry in list {
        let raw = entry
            .as_bytes()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "attachment file: entry"))?;
        out.push(
            Attachment::from_bytes(raw)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?,
        );
    }
    Ok(out)
}

/// Start an access point for tests: loopback, ephemeral port, pinned clock.
pub fn start_ap(identity: SigningKey, now: u64) -> io::Result<ApHandle> {
    start_ap_with(identity, None, None, Some(now))
}

/// Start an access point: `bind` defaults to loopback:0, `data_dir` enables
/// the append-only journal, `now_override` pins the clock.
pub fn start_ap_with(
    identity: SigningKey,
    bind: Option<SocketAddr>,
    data_dir: Option<PathBuf>,
    now_override: Option<u64>,
) -> io::Result<ApHandle> {
    let listener = TcpListener::bind(bind.unwrap_or(SocketAddr::from(([127, 0, 0, 1], 0))))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let ap_id = identity.verifying_key().to_bytes();

    let core = Arc::new(Mutex::new(ApCore::open(now_override, data_dir)?));
    let stop = Arc::new(AtomicBool::new(false));

    let c2 = Arc::clone(&core);
    let stop2 = Arc::clone(&stop);
    let join = std::thread::spawn(move || {
        while !stop2.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let st = Arc::clone(&c2);
                    std::thread::spawn(move || {
                        let _ = handle_conn(stream, st);
                    });
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    Ok(ApHandle {
        ap_id,
        addr,
        stop,
        core,
        join: Some(join),
    })
}

fn send_error(stream: &mut TcpStream, code: u8) -> io::Result<()> {
    let frame = error_frame(code, None)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "error frame"))?;
    write_frame(stream, &frame)
}

fn handle_conn(mut stream: TcpStream, core: Arc<Mutex<ApCore>>) -> io::Result<()> {
    let now = core.lock().unwrap_or_else(|e| e.into_inner()).now();

    // Handshake.
    let hello_frame = Frame::decode(&read_frame(&mut stream)?)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad frame"))?;
    if hello_frame.kind != wire::HELLO {
        send_error(&mut stream, ao_core::ErrorCode::BadEncoding.as_u8())?;
        return Ok(());
    }
    let hello = Hello::from_frame(&hello_frame)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad hello"))?;
    let cert = match DeviceCert::from_bytes(&hello.device_cert) {
        Ok(c) => c,
        Err(_) => {
            send_error(&mut stream, ao_core::ErrorCode::BadCert.as_u8())?;
            return Ok(());
        }
    };
    if cert.verify(&cert.device_pub, now).is_err() {
        send_error(&mut stream, ao_core::ErrorCode::BadCert.as_u8())?;
        return Ok(());
    }
    let writer = cert.device_pub;

    loop {
        let bytes = match read_frame(&mut stream) {
            Ok(b) => b,
            Err(_) => return Ok(()),
        };
        let frame = match Frame::decode(&bytes) {
            Ok(f) => f,
            Err(_) => {
                send_error(&mut stream, ao_core::ErrorCode::BadEncoding.as_u8())?;
                return Ok(());
            }
        };
        match frame.kind {
            wire::PUSH => {
                let push = match Push::from_frame(&frame) {
                    Ok(p) => p,
                    Err(_) => {
                        send_error(&mut stream, ao_core::ErrorCode::BadEncoding.as_u8())?;
                        continue;
                    }
                };
                let reply = core
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(&writer, &push)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "push reply"))?;
                write_frame(&mut stream, &reply)?;
            }
            wire::PULL => {
                let pull = match Pull::from_frame(&frame) {
                    Ok(p) => p,
                    Err(_) => {
                        send_error(&mut stream, ao_core::ErrorCode::BadEncoding.as_u8())?;
                        continue;
                    }
                };
                let reply = core
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .pull(&pull)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pull reply"))?;
                write_frame(&mut stream, &reply)?;
            }
            _ => {
                send_error(&mut stream, ao_core::ErrorCode::UnsupportedKind.as_u8())?;
                return Ok(());
            }
        }
    }
}
