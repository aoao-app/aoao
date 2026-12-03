//! Append-only journal for an access point.
//!
//! Records are tagged and length-prefixed, no serde, no database:
//!
//!   tag 1 (event)       recipient[32] || u32 len || encoded event
//!   tag 2 (attachment)  u32 len || encoded attachment
//!   tag 3 (redirect)    u32 len || encoded redirect
//!   tag 4 (treaty)      room_id[32] || u32 len || treaty bytes
//!   tag 5 (room event)  room_id[32] || u32 len || encoded event
//!
//! A torn tail record is ignored on replay; everything before it is intact.
//! Credentials are replayed without re-checking validity windows: they were
//! verified when accepted, and the journal is the authority after restart.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use ao_core::credentials::{Attachment, Redirect};

pub const TAG_EVENT: u8 = 1;
pub const TAG_ATTACHMENT: u8 = 2;
pub const TAG_REDIRECT: u8 = 3;
pub const TAG_TREATY: u8 = 4;
pub const TAG_ROOM_EVENT: u8 = 5;

#[derive(Default)]
pub struct Replay {
    pub events: Vec<([u8; 32], Vec<u8>)>,
    pub attachments: Vec<Attachment>,
    pub redirects: Vec<Redirect>,
    /// (room_id, treaty bytes), in journal order.
    pub treaties: Vec<([u8; 32], Vec<u8>)>,
    /// (room_id, event bytes), in journal order.
    pub room_events: Vec<([u8; 32], Vec<u8>)>,
}

pub struct Journal {
    file: File,
}

impl Journal {
    pub fn open(dir: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("journal.bin");
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self { file })
    }

    pub fn append_event(&mut self, recipient: &[u8; 32], raw: &[u8]) -> io::Result<()> {
        self.file.write_all(&[TAG_EVENT])?;
        self.file.write_all(recipient)?;
        self.write_blob(raw)?;
        self.file.flush()
    }

    pub fn append_attachment(&mut self, attachment: &Attachment) -> io::Result<()> {
        let bytes = attachment
            .to_bytes()
            .map_err(|_| io::Error::other("attachment"))?;
        self.file.write_all(&[TAG_ATTACHMENT])?;
        self.write_blob(&bytes)?;
        self.file.flush()
    }

    pub fn append_redirect(&mut self, redirect: &Redirect) -> io::Result<()> {
        let bytes = redirect
            .to_bytes()
            .map_err(|_| io::Error::other("redirect"))?;
        self.file.write_all(&[TAG_REDIRECT])?;
        self.write_blob(&bytes)?;
        self.file.flush()
    }

    pub fn append_treaty(&mut self, room_id: &[u8; 32], treaty: &[u8]) -> io::Result<()> {
        self.file.write_all(&[TAG_TREATY])?;
        self.file.write_all(room_id)?;
        self.write_blob(treaty)?;
        self.file.flush()
    }

    pub fn append_room_event(&mut self, room_id: &[u8; 32], raw: &[u8]) -> io::Result<()> {
        self.file.write_all(&[TAG_ROOM_EVENT])?;
        self.file.write_all(room_id)?;
        self.write_blob(raw)?;
        self.file.flush()
    }

    fn write_blob(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.file.write_all(&(bytes.len() as u32).to_be_bytes())?;
        self.file.write_all(bytes)
    }
}

/// Read every complete record; stop at the first truncated one.
pub fn replay(dir: &Path) -> io::Result<Replay> {
    let path: PathBuf = dir.join("journal.bin");
    let mut out = Replay::default();
    let file = match File::open(&path) {
        Ok(f) => f,
        Err(ref e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    let mut r = BufReader::new(file);
    loop {
        let mut tag = [0u8; 1];
        match r.read_exact(&mut tag) {
            Ok(()) => {}
            Err(_) => break,
        }
        let record = match tag[0] {
            TAG_EVENT => {
                let mut recipient = [0u8; 32];
                if r.read_exact(&mut recipient).is_err() {
                    break;
                }
                r.read_blob().map(|b| Some((recipient, b)))
            }
            TAG_ATTACHMENT => r
                .read_blob()
                .and_then(|b| Attachment::from_bytes(&b).map_err(|_| ()))
                .map(|a| {
                    out.attachments.push(a);
                    None
                }),
            TAG_REDIRECT => r
                .read_blob()
                .and_then(|b| Redirect::from_bytes(&b).map_err(|_| ()))
                .map(|d| {
                    out.redirects.push(d);
                    None
                }),
            TAG_TREATY => {
                let mut room_id = [0u8; 32];
                if r.read_exact(&mut room_id).is_err() {
                    break;
                }
                r.read_blob().map(|b| {
                    out.treaties.push((room_id, b));
                    None
                })
            }
            TAG_ROOM_EVENT => {
                let mut room_id = [0u8; 32];
                if r.read_exact(&mut room_id).is_err() {
                    break;
                }
                r.read_blob().map(|b| {
                    out.room_events.push((room_id, b));
                    None
                })
            }
            _ => break,
        };
        match record {
            Ok(Some(ev)) => out.events.push(ev),
            Ok(None) => {}
            Err(_) => break,
        }
    }
    Ok(out)
}

trait ReadBlob {
    fn read_blob(&mut self) -> Result<Vec<u8>, ()>;
}

impl ReadBlob for BufReader<File> {
    fn read_blob(&mut self) -> Result<Vec<u8>, ()> {
        let mut len = [0u8; 4];
        self.read_exact(&mut len).map_err(|_| ())?;
        let n = u32::from_be_bytes(len) as usize;
        if n > crate::net::MAX_FRAME {
            return Err(());
        }
        let mut buf = vec![0u8; n];
        self.read_exact(&mut buf).map_err(|_| ())?;
        Ok(buf)
    }
}
