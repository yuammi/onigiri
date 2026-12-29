//! Pure domain models, brand constants, structured errors, Open-Core traits,
//! and typed event contracts for Onigiri.
//!
//! This crate intentionally performs ZERO external I/O (no filesystem, network,
//! database, or OS keystore access).

pub mod brand;
pub mod error;
pub mod events;
pub mod kernel_layout;
pub mod models;
pub mod traits;

pub use brand::BrandConfig;
pub use error::{AppError, AppResult, ErrorCode};
