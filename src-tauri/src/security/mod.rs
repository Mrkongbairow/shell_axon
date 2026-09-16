//! Shellaxon Security Domain
//!
//! Framework-independent security broker and enforcement domain.
//! Strictly forbids unsafe code and isolates execution credentials from AI providers.

#![forbid(unsafe_code)]

pub mod approval;
pub mod audit;
pub mod broker;
pub mod capability;
pub mod confirmation;
pub mod digest;
pub mod executor;
pub mod ids;
pub mod policy;
pub mod proposal;
pub mod redaction;
pub mod risk;

#[cfg(test)]
mod tests;
