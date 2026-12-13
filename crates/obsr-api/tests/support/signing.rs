use std::{collections::BTreeMap, iter, sync::Mutex};

use futures_util::future::BoxFuture;
use obsr_api::ProjectKeys;
use obsr_backend::{KeyOwner, ProjectKey, SigningError};
use obsr_model::types::ProjectName;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Call {
    Lookup(ProjectName),
    CreateKey(ProjectName, Option<u32>),
    ExtendKey(ProjectName, Option<u32>),
    DeleteKey(ProjectName),
}

pub(super) struct FakeProjectKeys {
    generated: ProjectKey,
    lookup_only: bool,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    projects: BTreeMap<ProjectName, ProjectKey>,
    global: Option<ProjectKey>,
    calls: Vec<Call>,
    next_error: Option<SigningError>,
    create_error: Option<SigningError>,
}

impl FakeProjectKeys {
    pub(super) fn new(generated: ProjectKey) -> Self {
        Self {
            generated,
            lookup_only: false,
            state: Mutex::default(),
        }
    }

    pub(super) fn lookup_only(mut self) -> Self {
        self.lookup_only = true;
        self
    }

    pub(super) fn insert(&self, key: ProjectKey) {
        let mut state = self.state.lock().expect("signing fake state");
        match &key.owner {
            KeyOwner::Project(project) => {
                state.projects.insert(project.clone(), key);
            }
            KeyOwner::Global => state.global = Some(key),
        }
    }

    pub(super) fn fail_next(&self, error: SigningError) {
        self.state.lock().expect("signing fake state").next_error = Some(error);
    }

    pub(super) fn fail_create(&self, error: SigningError) {
        self.state.lock().expect("signing fake state").create_error = Some(error);
    }

    pub(super) fn take_calls(&self) -> Vec<Call> {
        std::mem::take(&mut self.state.lock().expect("signing fake state").calls)
    }

    fn record<T>(
        &self,
        call: Call,
        action: impl FnOnce(&mut State) -> Result<T, SigningError>,
    ) -> Result<T, SigningError> {
        let mut state = self.state.lock().expect("signing fake state");
        state.calls.push(call);
        if let Some(error) = state.next_error.take() {
            return Err(error);
        }
        action(&mut state)
    }
}

impl ProjectKeys for FakeProjectKeys {
    fn administrable(&self) -> bool {
        !self.lookup_only
    }

    fn public_key<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> BoxFuture<'a, Result<ProjectKey, SigningError>> {
        Box::pin(async move {
            self.record(Call::Lookup(project.clone()), |state| {
                iter::once(project.as_str())
                    .chain(project.parents())
                    .find_map(|name| state.projects.get(name))
                    .or(state.global.as_ref())
                    .cloned()
                    .ok_or(SigningError::NotFound)
            })
        })
    }

    fn create_key<'a>(
        &'a self,
        project: &'a ProjectName,
        expire_days: Option<u32>,
    ) -> BoxFuture<'a, Result<ProjectKey, SigningError>> {
        Box::pin(async move {
            self.record(Call::CreateKey(project.clone(), expire_days), |state| {
                if self.lookup_only {
                    return Err(SigningError::NotConfigured);
                }
                if let Some(error) = state.create_error.take() {
                    return Err(error);
                }
                let key = ProjectKey {
                    owner: KeyOwner::Project(project.clone()),
                    ..self.generated.clone()
                };
                state.projects.insert(project.clone(), key.clone());
                Ok(key)
            })
        })
    }

    fn extend_key<'a>(
        &'a self,
        project: &'a ProjectName,
        days: Option<u32>,
    ) -> BoxFuture<'a, Result<ProjectKey, SigningError>> {
        Box::pin(async move {
            self.record(Call::ExtendKey(project.clone(), days), |state| {
                if self.lookup_only {
                    return Err(SigningError::NotConfigured);
                }
                state
                    .projects
                    .get(project)
                    .cloned()
                    .ok_or(SigningError::NotFound)
            })
        })
    }

    fn delete_key<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> BoxFuture<'a, Result<bool, SigningError>> {
        Box::pin(async move {
            self.record(Call::DeleteKey(project.clone()), |state| {
                if self.lookup_only {
                    return Err(SigningError::NotConfigured);
                }
                Ok(state.projects.remove(project).is_some())
            })
        })
    }
}
