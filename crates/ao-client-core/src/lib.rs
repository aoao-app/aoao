//! aoao client core: the single implementation of client-side protocol
//! behaviour, with every platform concern behind a [`host`] trait.
//!
//! Deliberately absent: threads, timers, sockets, files, databases, UI.
//! A host calls in, the core answers; `tick` advances background work.

pub mod client;
pub mod host;

pub use client::{
    Client, ClientError, CoreEvent, Deps, PullOutcome, RoomCreated, RoomPullOutcome, SendOutcome,
    SendState,
};
pub use host::{
    Append, Clock, ContactRow, Endpoint, Error as HostError, EventRow, Keystore, OutboxRow,
    PushReply, Random, RoomAck, RoomRow, Storage, Transport, TransportError, TransportResult,
};
