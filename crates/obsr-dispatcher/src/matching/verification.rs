use obsr_model::types::{ExecutionClass, IsolationPolicy};

#[kani::proof]
fn stronger_isolation_only_removes_executors() {
    let level = |value| match value {
        0 => IsolationPolicy::Any,
        1 => IsolationPolicy::Vm,
        _ => IsolationPolicy::Kvm,
    };
    let loose = level(kani::any::<u8>());
    let tight = level(kani::any::<u8>());
    kani::assume(loose <= tight);
    let class = match kani::any::<u8>() {
        0 => ExecutionClass::Container,
        1 => ExecutionClass::Kata,
        _ => ExecutionClass::Kvm,
    };
    assert!(!tight.admits(class) || loose.admits(class));
    if class == ExecutionClass::Container && tight >= IsolationPolicy::Vm {
        assert!(!tight.admits(class));
    }
}
