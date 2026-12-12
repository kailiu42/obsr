use obsr_model::xml::constraints::{ConstraintSizeUnit, Sandbox};

use super::{constraints::sandbox_matches, size::integer_bytes};

#[kani::proof]
fn integer_size_conversion_is_exact_or_saturated_and_monotonic() {
    let (unit, shift) = match kani::any::<u8>() {
        0 => (ConstraintSizeUnit::KiB, 10),
        1 => (ConstraintSizeUnit::MiB, 20),
        2 => (ConstraintSizeUnit::GiB, 30),
        3 => (ConstraintSizeUnit::TiB, 40),
        _ => return,
    };
    let low: u64 = kani::any();
    let high: u64 = kani::any();
    kani::assume(low <= high);
    let minimum = integer_bytes(low, unit).expect("the selected unit is supported");
    let maximum = integer_bytes(high, unit).expect("the selected unit is supported");
    assert!(minimum <= maximum, "size conversion must preserve ordering");
    if high > (u64::MAX >> shift) {
        assert_eq!(maximum, u64::MAX, "overflow must saturate");
    } else {
        assert_eq!(maximum, high << shift, "the exact byte count must be kept");
    }
}

#[kani::proof]
#[kani::unwind(12)]
fn secure_sandbox_accepts_only_configured_names() {
    let names = ["kvm", "xen", "zvm", "custom", "lxc", "chroot", "KVM", ""];
    let index = usize::from(kani::any::<u8>());
    let start = usize::from(kani::any::<u8>());
    let end = usize::from(kani::any::<u8>());
    kani::assume(index < names.len() && start <= end && end <= names.len());
    let sandbox = names[index];
    assert_eq!(
        sandbox_matches(Sandbox::Secure, false, sandbox, &names[start..end]),
        (start..end).contains(&index),
        "a positive secure requirement must use the configured list",
    );
}
