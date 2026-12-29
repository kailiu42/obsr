//! Domain: `obsr-backend-core`.
//!
//! Owns scheduling by project, repository, and architecture, including leader
//! election, rebuild decisions, build information, and build job creation.
//!
//! RFC-0001 §§4, 7; OBSR-19.

mod aggregate;
pub mod buildinfo;
mod buildtime;
pub mod checker;
pub mod conflict;
pub mod core;
mod events;
pub mod expand;
mod jobs;
mod leader;
pub mod meta;
mod multibuild;
mod ondemand;
mod policy;
mod runtime;
mod score;
pub mod solv;
pub mod sources;
mod state;
pub mod status;
mod yocto;

pub use aggregate::check_aggregate_conditions;
pub use obsr_yocto::wave::PreciseLimits;
pub use ondemand::BuildInfoServer;
pub use runtime::Scheduler;
pub use yocto::{ExecutorImage, ExecutorImages, YoctoOptions};

async fn clock(conn: &mut sqlx::PgConnection) -> anyhow::Result<time::OffsetDateTime> {
    Ok(obsr_db::build::scheduling::database_time(conn).await?)
}

fn sha256_hex(digest: [u8; 32]) -> [u8; 64] {
    let mut hex = [0; 64];
    let digits = b"0123456789abcdef";
    for (byte, pair) in digest.into_iter().zip(hex.as_chunks_mut::<2>().0) {
        pair[0] = digits[(byte >> 4) as usize];
        pair[1] = digits[(byte & 0x0f) as usize];
    }
    hex
}
