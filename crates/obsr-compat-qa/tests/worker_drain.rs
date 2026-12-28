//! OBSR-641: run live cases through e2e/worker-drain.sh in disposable kind.

#[path = "worker_drain/lifecycle.rs"]
mod lifecycle;
#[path = "worker_drain/protocol.rs"]
mod protocol;
#[path = "worker_drain/xml.rs"]
mod xml;

// Prost emits the wire oneofs inline. The fixture keeps these generated
// representations rather than adding allocations just to satisfy this lint.
#[allow(clippy::large_enum_variant)]
mod wire {
    tonic::include_proto!("obsr.worker.v1");
}
