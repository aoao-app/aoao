//! File-backed keystore.
//!
//! On Unix the file is created 0600 inside a 0700 directory.
//!
//! On Windows the seed is wrapped with DPAPI (`CryptProtectData`, CurrentUser
//! scope) before it touches disk; the blob carries an eight-byte marker so a
//! file written before DPAPI existed still loads as plain bytes. The directory
//! lives under `%APPDATA%`, whose ACL is user-scoped.
//!
//! The keystore stores raw seeds; the core builds signing keys from them.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use ao_client_core::host::{Error, Keystore, Result};

/// Marks a seed file whose payload is a DPAPI blob, not the raw seed.
#[cfg(windows)]
const DPAPI_MAGIC: &[u8; 8] = b"AODPAPI1";

/// Minimal DPAPI binding: `CryptProtectData` / `CryptUnprotectData` from
/// crypt32, `LocalFree` from kernel32. Declared directly to keep the crate
/// free of a Windows-only dependency for two functions.
#[cfg(windows)]
mod dpapi {
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            data_in: *const DataBlob,
            descr: *const u16,
            entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            data_in: *const DataBlob,
            descr: *mut *mut u16,
            entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    /// CRYPTPROTECT_UI_FORBIDDEN: a background client must never pop a prompt.
    const UI_FORBIDDEN: u32 = 0x1;

    pub fn protect(plain: &[u8]) -> std::result::Result<Vec<u8>, String> {
        unsafe {
            let input = DataBlob {
                cb_data: plain.len() as u32,
                pb_data: plain.as_ptr() as *mut u8,
            };
            let mut out = DataBlob {
                cb_data: 0,
                pb_data: ptr::null_mut(),
            };
            let ok = CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                UI_FORBIDDEN,
                &mut out,
            );
            if ok == 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let bytes = std::slice::from_raw_parts(out.pb_data, out.cb_data as usize).to_vec();
            LocalFree(out.pb_data as *mut c_void);
            Ok(bytes)
        }
    }

    pub fn unprotect(blob: &[u8]) -> std::result::Result<Vec<u8>, String> {
        unsafe {
            let input = DataBlob {
                cb_data: blob.len() as u32,
                pb_data: blob.as_ptr() as *mut u8,
            };
            let mut out = DataBlob {
                cb_data: 0,
                pb_data: ptr::null_mut(),
            };
            let ok = CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                UI_FORBIDDEN,
                &mut out,
            );
            if ok == 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let bytes = std::slice::from_raw_parts(out.pb_data, out.cb_data as usize).to_vec();
            LocalFree(out.pb_data as *mut c_void);
            Ok(bytes)
        }
    }
}

pub struct FileKeystore {
    dir: PathBuf,
}

impl FileKeystore {
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&dir)?.permissions();
            perms.set_mode(0o700);
            fs::set_permissions(&dir, perms)?;
        }
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.key"))
    }
}

impl Keystore for FileKeystore {
    fn load(&self, name: &str) -> Result<Option<Vec<u8>>> {
        match fs::read(self.path(name)) {
            Ok(bytes) => {
                #[cfg(windows)]
                {
                    if let Some(blob) = bytes.strip_prefix(DPAPI_MAGIC) {
                        return dpapi::unprotect(blob).map(Some).map_err(Error::Backend);
                    }
                }
                Ok(Some(bytes))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Backend(e.to_string())),
        }
    }

    fn store(&self, name: &str, secret: &[u8]) -> Result<()> {
        #[cfg(windows)]
        let payload = {
            let mut wrapped = Vec::with_capacity(secret.len() + 64);
            wrapped.extend_from_slice(DPAPI_MAGIC);
            wrapped.extend(dpapi::protect(secret).map_err(Error::Backend)?);
            wrapped
        };
        #[cfg(not(windows))]
        let payload = secret.to_vec();
        let path = self.path(name);
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, payload).map_err(|e| Error::Backend(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
                .map_err(|e| Error::Backend(e.to_string()))?;
        }
        fs::rename(&tmp, &path).map_err(|e| Error::Backend(e.to_string()))?;
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<()> {
        match fs::remove_file(self.path(name)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::Backend(e.to_string())),
        }
    }
}
