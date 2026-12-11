//! Plaintext media objects on disk (§9): `<data dir>/media/<object hash>.bin`.
//!
//! The core decides what to keep; this host owns where. Locators are absolute
//! paths, so a desktop command can hand one to the OS "open" action without
//! touching the database.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use ao_client_core::host::{Error as HostError, Objects};

pub struct FileObjects {
    dir: PathBuf,
}

impl FileObjects {
    /// Open (creating if needed) the object directory under the client data
    /// directory.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    fn path_for(&self, object_hash: &[u8; 32]) -> PathBuf {
        let name: String = object_hash.iter().map(|b| format!("{b:02x}")).collect();
        self.dir.join(format!("{name}.bin"))
    }
}

impl Objects for FileObjects {
    fn put(&self, object_hash: &[u8; 32], plaintext: &[u8]) -> Result<String, HostError> {
        let path = self.path_for(object_hash);
        // Write beside the target and rename, so a crash never leaves a
        // half-written object under a content address.
        let tmp = path.with_extension("tmp");
        let write = || -> io::Result<()> {
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(plaintext)?;
            file.sync_all()?;
            std::fs::rename(&tmp, &path)
        };
        write().map_err(|e| HostError::Backend(format!("media object write: {e}")))?;
        Ok(path.to_string_lossy().into_owned())
    }

    fn get(&self, locator: &str) -> Result<Option<Vec<u8>>, HostError> {
        let path = Path::new(locator);
        match std::fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(HostError::Backend(format!("media object read: {e}"))),
        }
    }
}
