//! A repository with `block=never` never reports a dependency blocker.

use super::*;

#[kani::proof]
#[kani::unwind(8)]
fn never_ignores_unfinished_dependencies() {
    let source = MultibuildName::try_from("a").expect("valid package name");
    let deps = [Dependency {
        binary: "a-bin",
        source: &source,
        local: kani::any(),
        remote_notready: kani::any(),
    }];
    assert!(
        blocking(BlockMode::Never, &deps, |_| kani::any(), None)
            .next()
            .is_none()
    );
}
