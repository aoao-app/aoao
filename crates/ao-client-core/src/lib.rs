//! aoao client core: the single implementation of client-side protocol
//! behaviour, with every platform concern behind a [`host`] trait.
//!
//! Deliberately absent: threads, timers, sockets, files, databases, UI.
//! A host calls in, the core answers; `tick` advances background work.

pub mod client;
pub mod export;
pub mod host;
pub mod notify;

pub use client::{
    Client, ClientError, Conversation, CoreEvent, Deps, GrantSent, InviteAccepted, JoinAttempt,
    JoinRecord, JoinRequest, JoinState, MediaTarget, MemberRemoval, PullOutcome, ReceiptCover,
    ReceiptSent, RoomCreated, RoomDevice, RoomMessage, RoomMessagePage, RoomPullOutcome, Rotation,
    SendOutcome, SendState, SessionNegotiated, SessionState,
};
pub use export::{ExportAttachment, ExportBody, ExportDoc, ExportFormat, ExportQuote, ExportRow};
pub use host::{
    Append, Clock, ContactRow, Endpoint, Error as HostError, EventRow, Keystore, OutboxRow,
    PushReply, Random, RoomAck, RoomRow, Storage, Transport, TransportError, TransportResult,
};
