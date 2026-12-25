// Copyright 2026 Roy Woods
//! Clinquiry physician information exchange API and provider portal (research, non-clinical use only).
//! Synthetic data only. Not a medical device.

pub mod api;
pub mod cli;
pub mod demo;
pub mod error;
pub mod parse;
pub mod passwords;
pub mod portal;
pub mod procedures;
pub mod service;
pub mod store;

#[cfg(feature = "ai")]
pub mod ai;

pub use error::{ClinquiryError, Result};
pub use service::Clinquiry;
pub use store::Store;

pub const VERSION: &str = "0.2.0";
pub const COPYRIGHT: &str = "Copyright 2026 Roy Woods";
