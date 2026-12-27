//! Database and build-volume receipts at the boundary after a Yocto import.

use std::io::Read as _;

use obsr_db::yocto::config::{self, NewYoctoConfig};
use obsr_db::yocto::{domains, projects};
use obsr_model::yocto::{YoctoFeed, YoctoRole};
use serde_json::Value;
use sqlx::PgTransaction;

use super::*;

const COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PLAN_BLOB: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ATTEMPT: i32 = 2;

#[derive(Clone, Copy)]
pub enum Payload<'a> {
    Bytes(&'a [u8]),
    Sparse(u64),
}

pub struct Artifact<'a> {
    pub path: &'a str,
    pub payload: Payload<'a>,
}

impl<'a> Artifact<'a> {
    pub fn bytes(path: &'a str, bytes: &'a [u8]) -> Self {
        Self {
            path,
            payload: Payload::Bytes(bytes),
        }
    }
}

pub enum Outcome<'a> {
    Succeeded(&'a [Artifact<'a>]),
    Failed(&'a str),
    Missing,
}

pub struct Unit<'a> {
    pub target: Option<&'a str>,
    pub name: &'a str,
    pub outcome: Outcome<'a>,
}

pub struct Plan {
    pub id: i64,
    pub context: String,
    pub targets: BTreeMap<String, Value>,
}

pub struct Composition {
    pub fixture: Fixture,
    pub fingerprint: String,
    release: &'static str,
    domain_id: i64,
    configured: BTreeMap<String, String>,
    config_rev: i64,
    feed: Option<YoctoFeed>,
}

impl Composition {
    pub async fn start(release: &'static str, configured: &[(&str, &str)]) -> Result<Self> {
        Self::start_with_feed(release, configured, None).await
    }

    pub async fn start_with_feed(
        release: &'static str,
        configured: &[(&str, &str)],
        feed: Option<YoctoFeed>,
    ) -> Result<Self> {
        let fixture = Fixture::start_with_arches(&[X86]).await?;
        let configured = configured
            .iter()
            .map(|&(name, unit)| (name.into(), unit.into()))
            .collect::<BTreeMap<_, _>>();
        let mut tx = fixture.db().pool().begin().await?;
        let domain = domains::create_domain(&mut tx, "publisher-test", None).await?;
        PgPackages.soft_delete(&mut tx, fixture.package_id).await?;
        projects::install_role(&mut tx, fixture.project_id, YoctoRole::Composition).await?;
        projects::set_domain(&mut tx, fixture.project_id, Some(domain.id)).await?;
        if feed.is_some() {
            for (name, role) in [
                ("BitBake", YoctoRole::Bitbake),
                ("Meta:Test", YoctoRole::Layer),
            ] {
                let source = PgProjects.create(&mut tx, &name.parse()?).await?;
                projects::install_role(&mut tx, source.id, role).await?;
                projects::set_domain(&mut tx, source.id, Some(domain.id)).await?;
            }
        }
        let config_rev =
            Self::commit_config(&mut tx, fixture.project_id, release, &configured, feed).await?;
        assert_eq!(config_rev, 1);
        sqlx::query("INSERT INTO yocto_targets (repository_id, arch) VALUES ($1, $2)")
            .bind(fixture.id)
            .bind(X86)
            .execute(&mut *tx)
            .await?;
        let fingerprint = PgSigningKeys
            .resolve(&mut tx, &PROJECT.parse()?)
            .await?
            .context("fixture signing key")?
            .fingerprint;
        tx.commit().await?;
        Ok(Self {
            fixture,
            fingerprint,
            release,
            domain_id: domain.id,
            configured,
            config_rev,
            feed,
        })
    }

    async fn commit_config(
        tx: &mut PgTransaction<'_>,
        project_id: i64,
        release: &str,
        configured: &BTreeMap<String, String>,
        feed: Option<YoctoFeed>,
    ) -> Result<i64> {
        let targets = serde_json::to_string(&configured.keys().collect::<Vec<_>>())?;
        let mut content = format!(
            "version: 1\nrelease: {release}\nbitbake: {{ project: BitBake }}\n\
             distro: poky\nrepositories: {{ standard: {{ machine: qemux86-64 }} }}\n\
             targets: {targets}\n"
        );
        if let Some(feed) = feed {
            use std::fmt::Write as _;
            writeln!(
                content,
                "feed: {{enabled: {}, format: {}}}",
                feed.enabled,
                feed.format.as_str()
            )?;
        }
        let revision = config::commit(
            tx,
            project_id,
            NewYoctoConfig {
                content: &content,
                user_login: &"scheduler".parse()?,
                comment: None,
            },
        )
        .await?;
        Ok(revision.rev)
    }

    pub async fn set_feed(&mut self, feed: YoctoFeed) -> Result<()> {
        let mut tx = self.fixture.db().pool().begin().await?;
        let rev = Self::commit_config(
            &mut tx,
            self.fixture.project_id,
            self.release,
            &self.configured,
            Some(feed),
        )
        .await?;
        tx.commit().await?;
        self.config_rev = rev;
        self.feed = Some(feed);
        Ok(())
    }

    pub fn view(&self, unit: &str) -> PathBuf {
        self.fixture.package_view(X86, unit)
    }

    pub async fn install(&self, generation: i64, units: &[Unit<'_>]) -> Result<Plan> {
        let f = &self.fixture;
        let target = f.target(X86)?;
        let epoch = f.leaders[X86].epoch();
        let mut tx = f.db().pool().begin().await?;
        let bitbake = json!({"project": "BitBake", "commit": COMMIT, "subdir": null});
        let layer = json!({"project": "Meta:Test", "commit": COMMIT, "subdir": "meta"});
        let layers = if self.feed.is_some() {
            json!([{"project": "obsr:oe-core", "commit": COMMIT, "subdir": null}, layer])
        } else {
            json!([layer])
        };
        let context_digest = digest(format!("context {generation}").as_bytes());
        let context = json!({
            "digest": context_digest,
            "release": self.release,
            "machine": "qemux86-64",
            "distro": "poky",
            "bitbake": bitbake,
            "layers": layers,
        });
        let inputs = json!({
            "config_rev": self.config_rev,
            "domain_id": self.domain_id,
            "release": self.release,
            "machine": "qemux86-64",
            "distro": "poky",
            "targets": self.configured.keys().collect::<Vec<_>>(),
            "bitbake": bitbake,
            "layers": layers,
        });
        let plan_id = sqlx::query_scalar(
            "WITH context AS (
                 INSERT INTO yocto_contexts (repository_id, arch, digest, inputs)
                 VALUES ($1, $2, $3, $4) RETURNING id
             ), task AS (
                 INSERT INTO yocto_tasks (kind, context_id, repository_id, arch, state,
                     max_attempts, attempt, generation, settled_at, output)
                 SELECT 'plan', id, $1, $2, 'succeeded', 1, 1, $5, $5, '{}' FROM context
                 RETURNING id, context_id
             )
             INSERT INTO yocto_plans (context_id, repository_id, arch, epoch, generation,
                 settled_at, task_id, blob_sha256, stats, dispatched)
             SELECT context_id, $1, $2, $6, $5, $5, id, $7, $8, true FROM task RETURNING id",
        )
        .bind(f.id)
        .bind(X86)
        .bind(&context_digest)
        .bind(&inputs)
        .bind(generation)
        .bind(epoch)
        .bind(PLAN_BLOB)
        .bind(json!({"target_overrides": self.configured}))
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE yocto_targets SET current_plan_id = $3, requested_generation = $4,
                 settle_seq = $4 WHERE repository_id = $1 AND arch = $2",
        )
        .bind(f.id)
        .bind(X86)
        .bind(plan_id)
        .bind(generation)
        .execute(&mut *tx)
        .await?;

        let mut targets = BTreeMap::new();
        let mut receipts = BTreeMap::new();
        for unit in units {
            if let std::collections::btree_map::Entry::Vacant(receipt) = receipts.entry(unit.name) {
                receipt.insert(
                    self.store_unit(&mut tx, plan_id, &context_digest, unit)
                        .await?,
                );
            }
            if let Some(name) = unit.target {
                let checkpoint = receipts[unit.name].clone();
                targets.insert(name.to_owned(), checkpoint);
            }
        }

        let key = PgSigningKeys
            .resolve(&mut tx, &PROJECT.parse()?)
            .await?
            .context("fixture signing key")?;
        let micros = |instant: OffsetDateTime| {
            instant.unix_timestamp() * 1_000_000 + i64::from(instant.microsecond())
        };
        let key = json!({
            "id": key.id,
            "fingerprint": self.fingerprint,
            "valid": true,
            "created_at_us": micros(key.created_at),
            "expires_at_us": key.expires_at.map(micros),
        });
        let mut policy = json!({
            "release": self.release,
            "key": key,
            "targets": targets.iter().map(|(name, target)| (name, &target["unit"]))
                .collect::<BTreeMap<_, _>>(),
        });
        let feed = self.feed.filter(|feed| feed.enabled).map(|feed| {
            let format = feed.format.as_str();
            policy["feed"] = json!(format);
            json!({
                "format": format,
                "complete": receipts.values().all(|unit| !unit["origin"].is_null()),
                "units": receipts,
            })
        });
        policy.sort_all_objects();
        let policy_digest = digest(&serde_json::to_vec(&policy)?);
        let mut checkpoint = json!({
            "yocto_plan_id": plan_id,
            "publication": {
                "format": "yocto",
                "input_generation": generation,
                "policy_digest": policy_digest,
                "key": key,
                "context": context,
                "contexts": {(&context_digest): context},
                "targets": targets,
            },
        });
        if let Some(feed) = feed {
            checkpoint["publication"]["feed"] = feed;
        }
        PgPrpaState
            .store_if_changed(
                &mut tx,
                &SchedulerEpoch {
                    arch: target.arch.clone(),
                    epoch,
                },
                &target,
                &PrpaStateUpdate {
                    state: RepoStateCode::Finished,
                    details: None,
                    dirty: false,
                    packstatus: PackStatusSnapshot {
                        format: 1,
                        packages: BTreeMap::new(),
                    },
                    lastcheck: Some(checkpoint),
                },
            )
            .await?;
        tx.commit().await?;
        Ok(Plan {
            id: plan_id,
            context: context_digest,
            targets,
        })
    }

    async fn store_unit(
        &self,
        tx: &mut PgTransaction<'_>,
        plan: i64,
        context_digest: &str,
        unit: &Unit<'_>,
    ) -> Result<Value> {
        let signature = digest(format!("{plan}/{}", unit.name).as_bytes());
        sqlx::query(
            "INSERT INTO yocto_plan_units (plan_id, unit, pn, layer, recipe_path, appends, signature)
             VALUES ($1, $2, $2, 'Meta:Test', 'recipes/core.bb', '[]', $3)",
        )
        .bind(plan)
        .bind(unit.name)
        .bind(&signature)
        .execute(&mut **tx)
        .await?;
        let (state, details) = match &unit.outcome {
            Outcome::Succeeded(_) => ("succeeded", None),
            Outcome::Failed(details) => ("failed", Some(*details)),
            Outcome::Missing => {
                return Ok(json!({"unit": unit.name, "state": "blocked",
                                 "details": "dependency failed", "origin": null}));
            }
        };
        // The build queue may already have pruned these jobs; the per-attempt
        // import history and latest result are the durable inputs to publication.
        let job: i64 =
            sqlx::query_scalar("SELECT nextval(pg_get_serial_sequence('build_jobs', 'id'))")
                .fetch_one(&mut **tx)
                .await?;
        let actual = (state == "succeeded").then_some(signature.as_str());
        sqlx::query(
            "WITH history AS (
                 INSERT INTO yocto_unit_history (repository_id, arch, unit, plan_id, job_id,
                     attempt, expected_signature, actual_signature, status, details)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING *
             )
             INSERT INTO yocto_unit_results AS old (repository_id, arch, unit, plan_id, job_id,
                 job_attempt, expected_signature, actual_signature, status, details,
                 last_success_signature)
             SELECT repository_id, arch, unit, plan_id, job_id, attempt,
                 expected_signature, actual_signature, status, details, actual_signature FROM history
             ON CONFLICT (repository_id, arch, unit) DO UPDATE SET
                 plan_id = EXCLUDED.plan_id, job_id = EXCLUDED.job_id,
                 job_attempt = EXCLUDED.job_attempt, expected_signature = EXCLUDED.expected_signature,
                 actual_signature = EXCLUDED.actual_signature, status = EXCLUDED.status,
                 details = EXCLUDED.details, last_success_signature =
                     COALESCE(EXCLUDED.last_success_signature, old.last_success_signature)",
        )
        .bind(self.fixture.id)
        .bind(X86)
        .bind(unit.name)
        .bind(plan)
        .bind(job)
        .bind(ATTEMPT)
        .bind(&signature)
        .bind(actual)
        .bind(state)
        .bind(details)
        .execute(&mut **tx)
        .await?;
        if let Outcome::Succeeded(artifacts) = &unit.outcome {
            let view = self.view(unit.name);
            if view.try_exists()? {
                fs::remove_dir_all(&view)?;
            }
            fs::create_dir_all(&view)?;
            fs::write(view.join(".job"), format!("{job}/{ATTEMPT}/{job}"))?;
            for artifact in *artifacts {
                let path = view.join(artifact.path);
                fs::create_dir_all(path.parent().context("artifact directory")?)?;
                let (sha256, size) = match artifact.payload {
                    Payload::Bytes(data) => {
                        fs::write(&path, data)?;
                        (digest(data), u64::try_from(data.len())?)
                    }
                    Payload::Sparse(size) => {
                        fs::File::create(&path)?.set_len(size)?;
                        (file_digest(&path)?, size)
                    }
                };
                sqlx::query(
                    "INSERT INTO yocto_import_artifacts (job_id, attempt, unit, path, sha256, size)
                     VALUES ($1, $2, $3, $4, $5, $6)",
                )
                .bind(job)
                .bind(ATTEMPT)
                .bind(unit.name)
                .bind(artifact.path)
                .bind(sha256)
                .bind(i64::try_from(size)?)
                .execute(&mut **tx)
                .await?;
            }
        }
        let origin = actual.map(|signature| {
            json!({
                "plan_id": plan,
                "context_digest": context_digest,
                "job": job,
                "attempt": ATTEMPT,
                "signature": signature,
            })
        });
        Ok(
            json!({"unit": unit.name, "state": state, "details": details,
                  "origin": origin}),
        )
    }

    pub async fn pins(&self) -> Result<Vec<(i64, String)>> {
        Ok(sqlx::query_as(
            "SELECT plan_id, snapshot FROM yocto_plan_publication_refs
             WHERE repository_id = $1 AND arch = $2 ORDER BY plan_id, snapshot",
        )
        .bind(self.fixture.id)
        .bind(X86)
        .fetch_all(self.fixture.db().pool())
        .await?)
    }
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn file_digest(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let len = file.read(&mut buffer)?;
        if len == 0 {
            return Ok(hex::encode(hash.finalize()));
        }
        hash.update(&buffer[..len]);
    }
}
