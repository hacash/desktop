//! Transaction pipeline for the P2 wallet (WALLET-P2-PLAN.md §1).
//!
//! Module ownership boundaries:
//! - `profile`: frozen chain configs and the pure hac-v1 policy engine.
//! - `review`: decoded-transaction review snapshots shared by both machines.
//! - `handoff`: the v1 JSON shell and raw TxBody hex exchange codec.
//! - `draft`: local draft domain and versioning rules.
//! - `journal`: persistent local transaction log (§5.2).
//! - `submit`: submission state machine and confirmation tracking (§7).
//! - `confirm`: confirmation side index + confirmation math (§7.1, T08).
//! - `signer`: offline signing on top of the vault (§6, added in wave 3).
//!
//! Pure modules here must not depend on Tauri, HTTP, storage or the clock;
//! time and randomness are always passed in as parameters.

pub(crate) mod commands_support;
pub(crate) mod confirm;
pub(crate) mod draft;
pub(crate) mod handoff;
pub(crate) mod journal;
pub(crate) mod profile;
pub(crate) mod review;
pub(crate) mod signer;
pub(crate) mod submit;
