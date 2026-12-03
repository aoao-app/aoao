//! aoao runtime: an access point and a client speaking the framed protocol.

pub mod ap;
pub mod ap_core;
pub mod client;
pub mod iroh;
pub mod net;
pub mod persistence;
pub mod transport;
pub mod wire;

pub use ap::{start_ap, start_ap_with, ApHandle};
pub use ap_core::ApCore;
pub use client::Client;
pub use iroh::{IrohAp, IrohWire};
pub use transport::Wire;
