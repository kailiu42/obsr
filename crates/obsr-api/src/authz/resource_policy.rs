//! Field-level authorization for replacing an otherwise editable resource policy.

use obsr_model::types::{IsolationPolicy, ResourcePolicy};

#[derive(Debug, Clone, Copy)]
pub(crate) enum Editor {
    Maintainer,
    Admin,
}

pub(crate) const ISOLATION_VALUES: [Option<IsolationPolicy>; 4] = [
    None,
    Some(IsolationPolicy::Any),
    Some(IsolationPolicy::Vm),
    Some(IsolationPolicy::Kvm),
];

/// The scope being edited and, for a package, its project's explicit isolation.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Scope {
    Project,
    Package { project: Option<IsolationPolicy> },
}

impl Scope {
    /// Reports which fields a proposed replacement is not authorized to change.
    pub(crate) fn denied_fields(
        self,
        editor: Editor,
        old: &ResourcePolicy,
        new: &ResourcePolicy,
    ) -> Vec<&'static str> {
        if matches!(editor, Editor::Admin) {
            return Vec::new();
        }
        [
            (
                "isolation_policy",
                !self.may_set_isolation(editor, old.isolation_policy, new.isolation_policy),
            ),
            ("worker_pool", old.worker_pool != new.worker_pool),
            ("cap_cpu", old.cap_cpu != new.cap_cpu),
            ("cap_memory", old.cap_memory != new.cap_memory),
            ("cap_disk", old.cap_disk != new.cap_disk),
        ]
        .into_iter()
        .filter_map(|(field, denied)| denied.then_some(field))
        .collect()
    }

    /// Reports whether an editor may set an explicit value or restore inheritance.
    pub(crate) fn may_set_isolation(
        self,
        editor: Editor,
        old: Option<IsolationPolicy>,
        new: Option<IsolationPolicy>,
    ) -> bool {
        if matches!(editor, Editor::Admin) {
            return true;
        }
        let preserves_isolation = |other| effective(new, other) >= effective(old, other);
        match self {
            // VM and KVM children cannot regress unless the Any child also regresses.
            // The unset child must be checked separately because it uses the VM default.
            Self::Project => {
                preserves_isolation(None) && preserves_isolation(Some(IsolationPolicy::Any))
            }
            Self::Package { project } => preserves_isolation(project),
        }
    }
}

fn effective(a: Option<IsolationPolicy>, b: Option<IsolationPolicy>) -> IsolationPolicy {
    a.max(b).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use obsr_model::types::EffectivePolicy;

    use super::*;

    fn merged(
        project: Option<IsolationPolicy>,
        package: Option<IsolationPolicy>,
    ) -> IsolationPolicy {
        let project = project.map(|isolation| ResourcePolicy {
            isolation_policy: Some(isolation),
            ..Default::default()
        });
        let package = package.map(|isolation| ResourcePolicy {
            isolation_policy: Some(isolation),
            ..Default::default()
        });
        EffectivePolicy::merge(project.as_ref(), package.as_ref()).isolation_policy
    }

    #[test]
    fn project_edits_preserve_effective_isolation_for_every_child() {
        for old in ISOLATION_VALUES {
            for new in ISOLATION_VALUES {
                let preserves_all = ISOLATION_VALUES
                    .into_iter()
                    .all(|child| merged(new, child) >= merged(old, child));
                assert_eq!(
                    Scope::Project.may_set_isolation(Editor::Maintainer, old, new),
                    preserves_all,
                    "project {old:?} -> {new:?}",
                );
                assert!(Scope::Project.may_set_isolation(Editor::Admin, old, new));
            }
        }
    }

    #[test]
    fn package_edits_preserve_effective_isolation_under_every_parent() {
        for project in ISOLATION_VALUES {
            let scope = Scope::Package { project };
            for old in ISOLATION_VALUES {
                for new in ISOLATION_VALUES {
                    assert_eq!(
                        scope.may_set_isolation(Editor::Maintainer, old, new),
                        merged(project, new) >= merged(project, old),
                        "package {old:?} -> {new:?} under {project:?}",
                    );
                    assert!(scope.may_set_isolation(Editor::Admin, old, new));
                }
            }
        }
    }

    #[test]
    fn a_maintainer_can_neither_set_nor_change_nor_clear_each_admin_field() {
        let empty = ResourcePolicy::default();
        let filled = ResourcePolicy {
            worker_pool: Some("fast".into()),
            cap_cpu: Some(1_000),
            cap_memory: Some(1 << 30),
            cap_disk: Some(1 << 30),
            ..Default::default()
        };
        for (field, changed) in [
            (
                "worker_pool",
                ResourcePolicy {
                    worker_pool: Some("slow".into()),
                    ..filled.clone()
                },
            ),
            (
                "cap_cpu",
                ResourcePolicy {
                    cap_cpu: Some(2_000),
                    ..filled.clone()
                },
            ),
            (
                "cap_memory",
                ResourcePolicy {
                    cap_memory: Some(2 << 30),
                    ..filled.clone()
                },
            ),
            (
                "cap_disk",
                ResourcePolicy {
                    cap_disk: Some(2 << 30),
                    ..filled.clone()
                },
            ),
        ] {
            assert_eq!(
                Scope::Project.denied_fields(Editor::Maintainer, &filled, &changed),
                [field],
            );
        }
        let admin_fields = ["worker_pool", "cap_cpu", "cap_memory", "cap_disk"];
        for (old, new) in [(&empty, &filled), (&filled, &empty)] {
            assert_eq!(
                Scope::Project.denied_fields(Editor::Maintainer, old, new),
                admin_fields,
            );
            assert!(
                Scope::Project
                    .denied_fields(Editor::Admin, old, new)
                    .is_empty()
            );
        }

        let edited = ResourcePolicy {
            isolation_policy: Some(IsolationPolicy::Kvm),
            max_jobs: Some(4),
            capabilities: ["gpu".to_owned()].into(),
            ..filled.clone()
        };
        assert!(
            Scope::Project
                .denied_fields(Editor::Maintainer, &filled, &edited)
                .is_empty()
        );
        assert_eq!(
            Scope::Project.denied_fields(Editor::Maintainer, &edited, &filled),
            ["isolation_policy"],
        );
    }
}
