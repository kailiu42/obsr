/// Subtracts dispatched but unacknowledged assignments from the reported free slots.
#[must_use]
pub const fn credit(ready: u32, pending: u32) -> u32 {
    ready.saturating_sub(pending)
}
