#![no_main]

use libfuzzer_sys::fuzz_target;
use obsr_solv::{Pool, RepoId};

fn identity(pool: &Pool, repo: RepoId) -> Vec<(String, String)> {
    pool.packages(repo)
        .map(|id| {
            let pkg = pool.pkg(id).expect("package from the same repository");
            (pkg.name().to_owned(), pkg.arch().to_owned())
        })
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let mut pool = Pool::new();
    let Ok(repo) = pool.repo_from_solv("input", data) else {
        return;
    };
    let mut bytes = Vec::new();
    pool.write_solv(repo, &mut bytes)
        .expect("serialize accepted solv data");
    let mut reload = Pool::new();
    let reloaded = reload
        .repo_from_solv("reload", &bytes)
        .expect("read output of serializer");
    assert_eq!(identity(&pool, repo), identity(&reload, reloaded));
});
