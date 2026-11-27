//! Encrypted vault storage: key envelope, items, folders and sync.
//! The server stores and returns ciphertext; it never interprets it.

pub mod dto;
pub mod handlers;
pub mod repository;
pub mod service;
