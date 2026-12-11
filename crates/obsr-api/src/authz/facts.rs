use obsr_db::source::meta::{FlagSpec, GroupSpec, PersonSpec};
use obsr_model::types::{GlobalRole, GroupTitle, Login, PackageName, ProjectName};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct SubjectFacts {
    pub(super) user_id: i64,
    pub(super) login: Login,
    pub(super) global_roles: Vec<GlobalRole>,
    pub(super) groups: Vec<GroupTitle>,
    pub(super) suspended: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct ProjectFacts {
    pub(super) id: i64,
    pub(super) name: ProjectName,
    #[serde(with = "flag_specs")]
    pub(super) flags: Vec<FlagSpec>,
    #[serde(with = "person_specs")]
    pub(super) people: Vec<PersonSpec>,
    #[serde(with = "group_specs")]
    pub(super) groups: Vec<GroupSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PackageFacts {
    pub(super) id: i64,
    pub(super) name: PackageName,
    #[serde(with = "flag_specs")]
    pub(super) flags: Vec<FlagSpec>,
    #[serde(with = "person_specs")]
    pub(super) people: Vec<PersonSpec>,
    #[serde(with = "group_specs")]
    pub(super) groups: Vec<GroupSpec>,
}

// Keep the cache wire format in the API, without copying repository metadata on writes.
macro_rules! spec_vec {
    ($spec:ty, $remote:literal { $($field:ident: $ty:ty),+ $(,)? }) => {
        use serde::{Deserialize, Deserializer, Serialize, Serializer};

        #[derive(Serialize, Deserialize)]
        #[serde(remote = $remote)]
        struct Wire {
            $($field: $ty),+
        }

        #[derive(Serialize)]
        struct Encode<'a>(#[serde(with = "Wire")] &'a $spec);

        #[derive(Deserialize)]
        struct Decode(#[serde(with = "Wire")] $spec);

        pub(super) fn serialize<S: Serializer>(
            items: &[$spec],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            serializer.collect_seq(items.iter().map(Encode))
        }

        pub(super) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<$spec>, D::Error> {
            Vec::<Decode>::deserialize(deserializer)
                .map(|items| items.into_iter().map(|item| item.0).collect())
        }
    };
}

mod flag_specs {
    use obsr_model::types::{Arch, FlagKind, FlagState, RepoName};

    use super::FlagSpec;

    spec_vec!(FlagSpec, "FlagSpec" {
        kind: FlagKind,
        state: FlagState,
        repository: Option<RepoName>,
        arch: Option<Arch>,
    });
}

mod person_specs {
    use obsr_model::types::LocalRole;

    use super::{Login, PersonSpec};

    spec_vec!(PersonSpec, "PersonSpec" {
        login: Login,
        role: LocalRole,
    });
}

mod group_specs {
    use obsr_model::types::LocalRole;

    use super::{GroupSpec, GroupTitle};

    spec_vec!(GroupSpec, "GroupSpec" {
        title: GroupTitle,
        role: LocalRole,
    });
}
