use std::sync::Arc;

use obsr_backend::source::BackendSourceService;
use obsr_db::testing::TestDb;

pub fn sources(db: &TestDb) -> Arc<BackendSourceService> {
    Arc::new(BackendSourceService::connect(db.db().clone(), "unused").expect("source client"))
}
