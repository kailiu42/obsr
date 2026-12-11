use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use obsr_solv::depsort::{self, SccMode};
use obsr_solv::expander::{ExpandRequest, Expander, ExpanderConfig};
use obsr_solv::meta::{self, GenMetaAlgo, MetaInput};
use obsr_solv::{BinaryInfo, DistType, PkgRef, Pool, PrpNotReady, RepoId, RepoOrder};
use serde::Deserialize;
use serde_json::{Value, json};

const CASES: &str = include_str!("../difftest/golden-cases.json");
const GOLDEN: &str = include_str!("../difftest/golden.json");
const DIFFERENCES: &str = include_str!("../difftest/known-differences.toml");
type Results = BTreeMap<String, Value>;

#[derive(Deserialize)]
struct Case {
    name: String,
    #[serde(flatten)]
    operation: Operation,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Operation {
    Expand {
        pool: PoolInput,
        #[serde(default)]
        config: Config,
        requests: Vec<Vec<String>>,
    },
    Whatprovides {
        pool: PoolInput,
        queries: Vec<String>,
    },
    PrepareHashes {
        pool: PoolInput,
        local: String,
        #[serde(default)]
        notready: PrpNotReady,
    },
    Depsort(SortInput),
    Depsort2 {
        #[serde(flatten)]
        input: SortInput,
        sources: Option<HashMap<String, String>>,
    },
    GenMeta {
        subpackages: Vec<String>,
        lines: Vec<String>,
        #[serde(default)]
        algo: MetaAlgorithm,
    },
    AddMeta {
        base: Vec<String>,
        input: MetaData,
        bin: String,
        packid: Option<String>,
    },
    Diffdepth {
        left: Vec<String>,
        right: MetaData,
    },
    Pkg2data {
        pool: PoolInput,
        oracle_write: Option<PathBuf>,
    },
    LoadSolv {
        bytes: String,
    },
}

#[derive(Deserialize)]
struct PoolInput {
    #[serde(default)]
    dist: Distribution,
    #[serde(default)]
    unordered: bool,
    repositories: Vec<Repository>,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Distribution {
    #[default]
    Rpm,
    Deb,
    Arch,
    Apk,
}

impl From<Distribution> for DistType {
    fn from(dist: Distribution) -> Self {
        match dist {
            Distribution::Rpm => Self::Rpm,
            Distribution::Deb => Self::Deb,
            Distribution::Arch => Self::Arch,
            Distribution::Apk => Self::Apk,
        }
    }
}

#[derive(Deserialize)]
struct Repository {
    name: String,
    #[serde(flatten)]
    data: RepositoryData,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RepositoryData {
    Solv { solv: PathBuf },
    Packages { packages: Vec<Package> },
}

#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
    arch: String,
    epoch: Option<String>,
    release: Option<String>,
    source: Option<String>,
    path: Option<String>,
    id: Option<String>,
    hdrmd5: Option<String>,
    multiarch: Option<String>,
    annotation: Option<String>,
    #[serde(default)]
    provides: Vec<String>,
    #[serde(default)]
    requires: Vec<String>,
    #[serde(default)]
    conflicts: Vec<String>,
    #[serde(default)]
    obsoletes: Vec<String>,
    #[serde(default)]
    recommends: Vec<String>,
    #[serde(default)]
    suggests: Vec<String>,
    #[serde(default)]
    supplements: Vec<String>,
    #[serde(default)]
    enhances: Vec<String>,
}

impl From<Package> for BinaryInfo {
    fn from(package: Package) -> Self {
        Self {
            name: package.name,
            version: package.version,
            arch: package.arch,
            epoch: package.epoch,
            release: package.release,
            source: package.source,
            path: package.path,
            id: package.id,
            hdrmd5: package.hdrmd5,
            multiarch: package.multiarch,
            annotation: package.annotation,
            provides: package.provides,
            requires: package.requires,
            conflicts: package.conflicts,
            obsoletes: package.obsoletes,
            recommends: package.recommends,
            suggests: package.suggests,
            supplements: package.supplements,
            enhances: package.enhances,
            ..Self::default()
        }
    }
}

impl PoolInput {
    fn load(self, directory: &Path) -> (Pool, Vec<RepoId>, RepoOrder) {
        let mut pool = Pool::new();
        pool.set_disttype(self.dist.into());
        let repos = self
            .repositories
            .into_iter()
            .map(|repo| {
                let result = match repo.data {
                    RepositoryData::Solv { solv } => {
                        let path = directory.join(solv);
                        let bytes = fs::read(&path)
                            .unwrap_or_else(|err| panic!("reading {}: {err}", path.display()));
                        pool.repo_from_solv(&repo.name, &bytes)
                    }
                    RepositoryData::Packages { packages } => {
                        let packages: Vec<_> = packages.into_iter().map(BinaryInfo::from).collect();
                        pool.repo_from_data(&repo.name, &packages)
                    }
                };
                result.unwrap_or_else(|err| panic!("loading repo {}: {err}", repo.name))
            })
            .collect();
        let order = if self.unordered {
            RepoOrder::Unordered
        } else {
            RepoOrder::Ordered
        };
        pool.create_whatprovides(order)
            .expect("creating provider index");
        (pool, repos, order)
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Config {
    prefer: Vec<String>,
    ignore: Vec<String>,
    conflict: Vec<String>,
    fileprovides: BTreeMap<String, Vec<String>>,
    ignoreconflicts: bool,
    dorecommends: bool,
    dosupplements: bool,
    keepfilerequires: bool,
}

impl From<Config> for ExpanderConfig {
    fn from(config: Config) -> Self {
        Self {
            prefer: config.prefer,
            ignore: config
                .ignore
                .into_iter()
                .flat_map(|rule| {
                    let Some((consumer, targets)) = rule.split_once(':') else {
                        return vec![rule];
                    };
                    targets
                        .trim_end_matches([':', ','])
                        .split_terminator([':', ','])
                        .map(|target| format!("{consumer}:{target}"))
                        .collect()
                })
                .collect(),
            conflict: config.conflict,
            fileprovides: config.fileprovides,
            ignore_conflicts: config.ignoreconflicts,
            do_recommends: config.dorecommends,
            do_supplements: config.dosupplements,
            keep_file_requires: config.keepfilerequires,
            ..Self::default()
        }
    }
}

#[derive(Deserialize)]
struct SortInput {
    dependencies: HashMap<String, Vec<String>>,
    map: Option<HashMap<String, String>>,
    packages: Vec<String>,
    #[serde(default)]
    mode: SortMode,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SortMode {
    #[default]
    Cycles,
    Sccs,
    Both,
}

impl From<SortMode> for SccMode {
    fn from(mode: SortMode) -> Self {
        match mode {
            SortMode::Cycles => Self::Cycles,
            SortMode::Sccs => Self::Sccs,
            SortMode::Both => Self::Both,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum MetaAlgorithm {
    #[default]
    Legacy,
    CycleAware,
}

impl From<MetaAlgorithm> for GenMetaAlgo {
    fn from(algo: MetaAlgorithm) -> Self {
        match algo {
            MetaAlgorithm::Legacy => Self::Legacy,
            MetaAlgorithm::CycleAware => Self::CycleAware,
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MetaData {
    Lines(Vec<String>),
    Text(String),
}

impl MetaData {
    fn with_input<T>(&self, f: impl FnOnce(MetaInput<'_>) -> T) -> T {
        match self {
            Self::Lines(lines) => f(MetaInput::Lines(&as_bytes(lines))),
            Self::Text(text) => f(MetaInput::Text(text.as_bytes())),
        }
    }
}

fn as_bytes(lines: &[String]) -> Vec<&[u8]> {
    lines.iter().map(|line| line.as_bytes()).collect()
}

fn meta_lines(lines: impl IntoIterator<Item = impl AsRef<[u8]>>) -> Value {
    Value::Array(
        lines
            .into_iter()
            .map(|line| json!(str::from_utf8(line.as_ref()).expect("metadata fixture is UTF-8")))
            .collect(),
    )
}

fn package_identity(package: PkgRef<'_>) -> Value {
    let data = package.data();
    json!([
        package.repo_name(),
        data.name,
        data.arch,
        data.epoch,
        data.version,
        data.release
    ])
}

fn package_data(data: BinaryInfo) -> Value {
    let mut result = serde_json::Map::new();
    result.insert("name".into(), data.name.into());
    result.insert("arch".into(), data.arch.into());
    result.insert("version".into(), data.version.into());
    for (name, value) in [
        ("epoch", data.epoch),
        ("release", data.release),
        ("source", data.source),
        ("path", data.path),
        ("id", data.id),
        ("hdrmd5", data.hdrmd5),
        ("multiarch", data.multiarch),
        ("annotation", data.annotation),
    ] {
        if let Some(value) = value {
            result.insert(name.into(), value.into());
        }
    }
    for (name, deps) in [
        ("provides", data.provides),
        ("requires", data.requires),
        ("conflicts", data.conflicts),
        ("obsoletes", data.obsoletes),
        ("recommends", data.recommends),
        ("suggests", data.suggests),
        ("supplements", data.supplements),
        ("enhances", data.enhances),
    ] {
        if !deps.is_empty() {
            result.insert(name.into(), json!(deps));
        }
    }
    Value::Object(result)
}

fn all_data(pool: &Pool, repos: &[RepoId]) -> Value {
    Value::Array(
        repos
            .iter()
            .flat_map(|&repo| pool.packages(repo))
            .map(|id| package_data(pool.pkg(id).expect("repository package").data()))
            .collect(),
    )
}

fn evaluate(operation: Operation, directory: &Path) -> Value {
    match operation {
        Operation::Expand {
            pool,
            config,
            requests,
        } => {
            let (mut pool, _, order) = pool.load(directory);
            let config = config.into();
            Value::Array(
                requests
                    .into_iter()
                    .map(|args| {
                        pool.create_whatprovides(order)
                            .expect("reset provider index");
                        let expander = Expander::new(&mut pool, &config);
                        match expander.expand(&mut pool, &ExpandRequest::from_args(args)) {
                            Ok(mut result) => {
                                result.packages.sort_unstable();
                                json!({ "packages": result.packages })
                            }
                            Err(errors) => {
                                let errors: Vec<_> =
                                    errors.into_iter().map(|err| err.to_string()).collect();
                                json!({ "errors": errors })
                            }
                        }
                    })
                    .collect(),
            )
        }
        Operation::Whatprovides { pool, queries } => {
            let (mut pool, _, _) = pool.load(directory);
            Value::Array(
                queries
                    .into_iter()
                    .map(|query| {
                        let mut providers: Vec<_> = pool
                            .whatprovides(&query)
                            .into_iter()
                            .filter(|id| id.get() > 1)
                            .map(|id| package_identity(pool.pkg(id).expect("provider package")))
                            .collect();
                        providers.sort_by_cached_key(Value::to_string);
                        Value::Array(providers)
                    })
                    .collect(),
            )
        }
        Operation::PrepareHashes {
            pool,
            local,
            notready,
        } => {
            let (pool, _, _) = pool.load(directory);
            let mut result = pool.prepare_hashes(&local, &notready);
            let packages: BTreeMap<_, _> = result
                .dep2pkg
                .into_iter()
                .map(|(name, id)| {
                    (
                        name,
                        package_identity(pool.pkg(id).expect("prepared package")),
                    )
                })
                .collect();
            for subpackages in result.subpacks.values_mut() {
                subpackages.sort_unstable();
            }
            json!({
                "dep2pkg": packages,
                "dep2src": result.dep2src,
                "depislocal": result.depislocal,
                "notready": result.notready,
                "subpacks": result.subpacks,
            })
        }
        Operation::Depsort(input) => {
            let result = depsort::depsort(
                &input.dependencies,
                input.map.as_ref(),
                &input.packages,
                input.mode.into(),
            );
            json!({ "order": result.order, "cycles": result.cycles })
        }
        Operation::Depsort2 { input, sources } => {
            let result = depsort::depsort2(
                &input.dependencies,
                input.map.as_ref(),
                sources.as_ref(),
                &input.packages,
                input.mode.into(),
            );
            json!({ "order": result.order, "cycles": result.cycles })
        }
        Operation::GenMeta {
            subpackages,
            lines,
            algo,
        } => meta_lines(
            meta::gen_meta(&as_bytes(&subpackages), &as_bytes(&lines), algo.into())
                .expect("generating fixture metadata"),
        ),
        Operation::AddMeta {
            base,
            input,
            bin,
            packid,
        } => {
            let mut output = base.into_iter().map(String::into_bytes).collect();
            input.with_input(|input| {
                meta::add_meta(
                    &mut output,
                    input,
                    bin.as_bytes(),
                    packid.as_deref().map(str::as_bytes),
                );
            });
            meta_lines(output)
        }
        Operation::Diffdepth { left, right } => json!(
            right
                .with_input(|input| meta::diffdepth_meta(&as_bytes(&left), input))
                .expect("comparing fixture metadata")
        ),
        Operation::Pkg2data { pool, .. } => {
            let (pool, repos, _) = pool.load(directory);
            all_data(&pool, &repos)
        }
        Operation::LoadSolv { bytes } => {
            json!(
                Pool::new()
                    .repo_from_solv("damaged", bytes.as_bytes())
                    .is_ok()
            )
        }
    }
}

fn evaluate_all(input: &str, directory: &Path) -> Results {
    let cases: Vec<Case> = serde_json::from_str(input).expect("parsing differential cases");
    let mut results = Results::new();
    for case in cases {
        let result = evaluate(case.operation, directory);
        let name = case.name;
        assert!(
            results.insert(name.clone(), result).is_none(),
            "duplicate case {name}"
        );
    }
    results
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Registry {
    difference: Vec<Difference>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Difference {
    case: String,
    oracle: String,
    rust: String,
    reason: String,
}

fn compare(
    oracle: &Results,
    rust: &Results,
    exceptions: &[Difference],
) -> (Vec<Value>, Vec<Value>) {
    let keys: BTreeSet<_> = oracle.keys().chain(rust.keys()).collect();
    let mut unused: BTreeMap<_, _> = exceptions
        .iter()
        .map(|difference| (difference.case.as_str(), difference))
        .collect();
    assert_eq!(
        unused.len(),
        exceptions.len(),
        "duplicate known-difference case"
    );
    let mut registered = Vec::new();
    let mut unregistered = Vec::new();
    for case in keys {
        let (expected, actual) = (oracle.get(case), rust.get(case));
        if expected == actual {
            continue;
        }
        let mut diff = json!({ "case": case, "oracle": expected, "rust": actual });
        if let (Some(entry), Some(expected), Some(actual)) =
            (unused.get(case.as_str()), expected, actual)
            && serde_json::from_str::<Value>(&entry.oracle).expect("registered Oracle JSON")
                == *expected
            && serde_json::from_str::<Value>(&entry.rust).expect("registered Rust JSON") == *actual
            && !entry.reason.trim().is_empty()
        {
            diff["reason"] = json!(entry.reason);
            registered.push(diff);
            unused.remove(case.as_str());
        } else {
            unregistered.push(diff);
        }
    }
    for case in unused.keys() {
        unregistered.push(json!({ "case": case, "error": "stale or mismatched known difference" }));
    }
    (registered, unregistered)
}

fn registry() -> Vec<Difference> {
    toml::from_str::<Registry>(DIFFERENCES)
        .expect("parsing known differences")
        .difference
}

#[test]
fn golden_bssolv() {
    let oracle: Results = serde_json::from_str(GOLDEN).expect("parsing expected goldens");
    let actual = evaluate_all(CASES, Path::new(env!("CARGO_MANIFEST_DIR")));
    let exceptions = registry();
    let exceptions: Vec<_> = exceptions
        .into_iter()
        .filter(|entry| oracle.contains_key(&entry.case))
        .collect();
    let (_, failures) = compare(&oracle, &actual, &exceptions);
    assert!(failures.is_empty(), "golden differences: {failures:#?}");
}

#[test]
fn exception_does_not_hide_another_change_in_the_same_case() {
    let oracle = Results::from([("case".to_owned(), json!({"errors": ["old"]}))]);
    let rust = Results::from([("case".to_owned(), json!({"errors": ["new", "extra"]}))]);
    let exception = Difference {
        case: "case".into(),
        oracle: r#"{"errors":["old"]}"#.into(),
        rust: r#"{"errors":["new"]}"#.into(),
        reason: "different diagnostic for this condition".into(),
    };
    let (registered, failures) = compare(&oracle, &rust, &[exception]);
    assert!(registered.is_empty(), "must not waive the added diagnostic");
    assert!(
        failures.iter().any(|diff| diff["rust"] == rust["case"]),
        "unregistered diagnostic must appear in the report"
    );
}

fn oracle_command(directory: &Path, cases: &[Value]) -> Results {
    let runner = Path::new(env!("CARGO_MANIFEST_DIR")).join("difftest/oracle/run.sh");
    let mut child = Command::new("bash")
        .arg(runner)
        .arg("run")
        .env("OBSR_SOLV_WORKDIR", directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("starting the BSSolv oracle");
    let mut stdin = child.stdin.take().expect("piped oracle stdin");
    serde_json::to_writer(&mut stdin, cases).expect("sending cases to the oracle");
    drop(stdin);
    let output = child
        .wait_with_output()
        .expect("waiting for the BSSolv oracle");
    assert!(
        output.status.success(),
        "oracle exited with {}",
        output.status
    );
    serde_json::from_slice(&output.stdout).expect("parsing BSSolv results")
}

fn cross_read(input: &[Value], directory: &Path, oracle: &mut Results, rust: &mut Results) {
    let mut perl_cases = Vec::new();
    let mut comparisons = Vec::new();
    for raw in input
        .iter()
        .filter(|case| case.get("oracle_write").is_some())
    {
        let case: Case = serde_json::from_value(raw.clone()).expect("reading cross-read case");
        let name = case.name;
        let Operation::Pkg2data {
            pool,
            oracle_write: Some(written),
        } = case.operation
        else {
            panic!("case {name} requests a write outside pkg2data");
        };
        let [repo] = pool.repositories.as_slice() else {
            panic!("case {name} needs exactly one repository");
        };
        let repo_name = repo.name.clone();
        let dist = pool.dist;
        let (pool, repos, _) = pool.load(directory);
        let mut bytes = Vec::new();
        pool.write_solv(repos[0], &mut bytes)
            .expect("writing Rust .solv file");
        let rust_file = written.with_extension("rust.solv");
        fs::write(directory.join(&rust_file), bytes).expect("saving Rust .solv file");

        let perl_reads_rust = format!("{name}/perl-reads-rust");
        let rust_reads_perl = format!("{name}/rust-reads-perl");
        let perl_reads_perl = format!("{name}/perl-reads-perl");
        let mut perl_case = raw.clone();
        let obj = perl_case
            .as_object_mut()
            .expect("cross-read case is an object");
        obj.remove("oracle_write");
        obj.insert("name".into(), json!(perl_reads_rust));
        perl_case["pool"]["repositories"][0]["solv"] = json!(rust_file);
        perl_cases.push(perl_case.clone());
        perl_case["name"] = json!(perl_reads_perl);
        perl_case["pool"]["repositories"][0]["solv"] = json!(written);
        perl_cases.push(perl_case);
        let perl_input = PoolInput {
            dist,
            unordered: false,
            repositories: vec![Repository {
                name: repo_name,
                data: RepositoryData::Solv { solv: written },
            }],
        };
        let (pool, repos, _) = perl_input.load(directory);
        rust.insert(rust_reads_perl.clone(), all_data(&pool, &repos));
        comparisons.push((perl_reads_perl, perl_reads_rust, rust_reads_perl));
    }
    let mut results = oracle_command(directory, &perl_cases);
    for (perl_reads_perl, perl_reads_rust, rust_reads_perl) in comparisons {
        // The writer remaps and orders some IDs (e.g. Fedora's glibc provides).
        // Compare both post-write reads to Perl's own write/read, not its pre-write view.
        let baseline = results
            .remove(&perl_reads_perl)
            .expect("Perl write/read baseline");
        oracle.insert(perl_reads_rust.clone(), baseline.clone());
        oracle.insert(rust_reads_perl, baseline);
        rust.insert(
            perl_reads_rust.clone(),
            results
                .remove(&perl_reads_rust)
                .expect("Perl read of Rust output"),
        );
    }
}

#[test]
#[ignore = "requires the pinned BSSolv image and verified sample corpus (difftest/nightly.sh)"]
fn nightly_bssolv() {
    let directory = PathBuf::from(env::var_os("OBSR_SOLV_WORKDIR").expect("set by nightly.sh"));
    let cases_path = directory.join("corpus-cases.json");
    let corpus: Vec<Value> =
        serde_json::from_slice(&fs::read(cases_path).expect("reading prepared corpus cases"))
            .expect("parsing prepared corpus cases");
    let mut input: Vec<Value> = serde_json::from_str(CASES).expect("parsing golden cases");
    input.extend(corpus);
    let mut oracle = oracle_command(&directory, &input);
    let mut rust = evaluate_all(
        &serde_json::to_string(&input).expect("serializing case input"),
        &directory,
    );
    cross_read(&input, &directory, &mut oracle, &mut rust);

    let golden: Results = serde_json::from_str(GOLDEN).expect("parsing expected golden results");
    let oracle_golden: Results = golden
        .keys()
        .filter_map(|key| oracle.get(key).map(|result| (key.clone(), result.clone())))
        .collect();
    let (_, drift) = compare(&golden, &oracle_golden, &[]);
    let (registered, failures) = compare(&oracle, &rust, &registry());
    let report = json!({
        "compared_cases": oracle.len(),
        "oracle_golden_drift": drift,
        "registered": registered,
        "unregistered": failures,
    });
    let mut file = fs::File::create(directory.join("report.json")).expect("creating diff report");
    serde_json::to_writer_pretty(&mut file, &report).expect("writing diff report");
    writeln!(file).expect("ending diff report");
    assert!(
        failures.is_empty() && drift.is_empty(),
        "nightly differences; see {}",
        directory.join("report.json").display()
    );
}
