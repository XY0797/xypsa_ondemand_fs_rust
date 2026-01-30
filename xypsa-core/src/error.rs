use std::{ path::PathBuf, time::SystemTimeError };
use thiserror::Error;

#[derive(Debug, Error)]
pub enum XypsaError {
    #[error("I/O error: {0}")] Io(#[from] std::io::Error),
    #[error("File not found: {0}")] FileNotFound(PathBuf),
    #[error("OpenSSL error: {0}")] OpenSsl(#[from] openssl::error::ErrorStack),
    #[error("File modified during archive creation: {0}")] FileModified(PathBuf),
    #[error("File name too long: {0}")] FileNameTooLong(String),
    #[error("Invalid UTF-8: {0}")] InvalidUtf8(&'static str),
    #[error("Invalid time: {0}")] InvalidTime(#[from] SystemTimeError),
    #[error("Stream encryption failed: {0}")] StreamEncryptionFailed(&'static str),
    #[error("Offset out of range: {0}, len: {1}")] OffsetOutOfRange(u64, u64),
}
