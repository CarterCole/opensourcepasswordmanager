pub mod backend;
pub mod models;
pub mod postgres;
pub mod sqlite;

pub use backend::SecretBackend;
pub use models::*;

use sqlx::{Pool, Postgres, Sqlite};

#[derive(Clone)]
pub enum DbPool {
    Postgres(Pool<Postgres>),
    Sqlite(Pool<Sqlite>),
}

/// `aad_version` of a value stored before ciphertext was bound to its record.
pub const AAD_LEGACY: i16 = 0;
/// `aad_version` of a value bound to its record (see [`SecretBinding`]).
pub const AAD_V1: i16 = 1;

/// Everything the DB layer needs from a single encrypt call.
pub struct EncryptResult {
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub dek_id: uuid::Uuid,
    pub kek_version_id: uuid::Uuid,
    pub encrypted_dek: Vec<u8>,
    /// The value for the version row's `aad_version` column.
    pub aad_version: i16,
}

/// The record a secret version's ciphertext is bound to. The value and its DEK
/// decrypt only with the same binding they were encrypted with, so ciphertext
/// moved to another row, or a secret row moved to another path, fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretBinding {
    pub environment_id: uuid::Uuid,
    pub path: String,
    pub name: String,
    pub secret_id: uuid::Uuid,
    pub version_num: i32,
}

/// A secret version's stored ciphertext, as read from the database.
pub struct StoredValue<'a> {
    pub ciphertext: &'a [u8],
    pub nonce: &'a [u8],
    pub encrypted_dek: &'a [u8],
    pub dek_id: uuid::Uuid,
    pub aad_version: i16,
}

/// Encrypts a version's value for the record it will be stored as.
pub type EncryptFn = dyn Fn(&[u8], &SecretBinding) -> anyhow::Result<EncryptResult> + Send + Sync;
/// Decrypts a stored version, checking it belongs to the record.
pub type DecryptFn =
    dyn Fn(&StoredValue<'_>, &SecretBinding) -> anyhow::Result<Vec<u8>> + Send + Sync;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("invalid: {0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, DbError>;
