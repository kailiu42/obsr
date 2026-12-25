use schemars::{JsonSchema, generate::SchemaSettings};
use serde_json::Value;

use crate::{
    Component,
    components::{
        AdminConfig, ApiConfig, CachestoreConfig, DispatcherConfig, PublisherConfig,
        RepostoreConfig, SchedulerConfig, SignerConfig, SrcstoreConfig,
    },
};

/// Returns the JSON Schema for a deployment role's YAML file.
#[must_use]
pub fn schema(component: Component) -> Value {
    match component {
        Component::Api => for_type::<ApiConfig>(),
        Component::Scheduler => for_type::<SchedulerConfig>(),
        Component::Dispatcher => for_type::<DispatcherConfig>(),
        Component::Signer => for_type::<SignerConfig>(),
        Component::Srcstore => for_type::<SrcstoreConfig>(),
        Component::Repostore => for_type::<RepostoreConfig>(),
        Component::Cachestore => for_type::<CachestoreConfig>(),
        Component::Publisher => for_type::<PublisherConfig>(),
        Component::Admin => for_type::<AdminConfig>(),
    }
}

fn for_type<T: JsonSchema>() -> Value {
    SchemaSettings::draft2020_12()
        .into_generator()
        .into_root_schema_for::<T>()
        .into()
}
