//! Framed transport messages now live in `ao_core::wire`; this module keeps the
//! old path working for the runtime and its tests.

pub use ao_core::wire::*;
