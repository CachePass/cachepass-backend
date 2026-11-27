//! Feature modules. Each module: `handlers` (HTTP, thin) → `service`
//! (rules, transactions) → `repository` (SQL).

pub mod audit;
pub mod auth;
pub mod devices;
pub mod folders;
pub mod sessions;
pub mod users;
pub mod vault;
