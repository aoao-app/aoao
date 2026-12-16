//! aoao runtime: an access point and a client speaking the framed protocol.

pub mod ap;
pub mod ap_core;
pub mod client;
pub mod http;
pub mod iroh;
pub mod join;
pub mod net;
pub mod room_store;
pub mod transport;
pub mod wire;

pub use ap::{start_ap, start_ap_with, ApHandle};
pub use ap_core::{
    spawn_cleanup, spawn_room_sync, spawn_room_sync_with, sync_pass, ApCore, HelloAuth,
    SyncBackoff, SyncState,
};
pub use client::Client;
pub use http::{spawn_http, HttpWire, RoutingWire};
pub use iroh::{IrohAp, IrohWire};
pub use room_store::RoomStore;
pub use transport::{rejection, Rejected, Wire};
