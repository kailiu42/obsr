//! Domain: `obsr-data-db`.
//!
//! Owns PostgreSQL schema, migrations, and SQL, and exposes repositories, queues,
//! leases, advisory locks, and outbox primitives.
//!
//! RFC-0001 §§4–5; OBSR-5, OBSR-9, and OBSR-12.

pub mod advisory;
pub mod dispatch;
pub mod events;
pub mod leader;
pub mod lease;
pub mod migrate;
pub mod pool;
#[cfg(feature = "redis")]
pub mod redis;
pub mod tasks;
#[cfg(feature = "testing")]
pub mod testing;
pub mod wakeup;
