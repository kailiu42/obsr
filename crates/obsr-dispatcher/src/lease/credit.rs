use obsr_model::types::ResourceVector;

/// Subtracts dispatched but unacknowledged assignments from the reported free slots.
#[must_use]
pub const fn credit(ready: u32, pending: u32) -> u32 {
    ready.saturating_sub(pending)
}

/// Debits a dispatched grant without trusting an acknowledgement to replace Ready.
pub(crate) const fn resource_credit(free: ResourceVector, grant: ResourceVector) -> ResourceVector {
    ResourceVector {
        cpu_millis: free.cpu_millis.saturating_sub(grant.cpu_millis),
        memory_bytes: free.memory_bytes.saturating_sub(grant.memory_bytes),
        disk_bytes: free.disk_bytes.saturating_sub(grant.disk_bytes),
    }
}

pub(crate) const fn fits(demand: ResourceVector, free: ResourceVector) -> bool {
    demand.cpu_millis <= free.cpu_millis
        && demand.memory_bytes <= free.memory_bytes
        && demand.disk_bytes <= free.disk_bytes
}

pub(crate) const fn has_resource_credit(free: ResourceVector) -> bool {
    free.cpu_millis > 0 && free.memory_bytes > 0 && free.disk_bytes > 0
}
