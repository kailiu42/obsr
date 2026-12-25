use obsr_db::yocto::hashequiv::{self, OutputMapping, OutputReport};
use serde_json::{Map, Value, json};
use sqlx::{PgPool, PgTransaction};

use crate::{CommandError, SessionAccess, begin_read, begin_write, storage_error, text};

const PROVENANCE: [&str; 6] = ["owner", "PN", "PV", "PR", "task", "outhash_siginfo"];

#[derive(Default)]
pub(crate) struct Refresh {
    pending: Vec<(Box<str>, Box<str>)>,
}

impl Refresh {
    pub(crate) fn is_full(&self) -> bool {
        self.pending.len() >= 128
    }

    fn push(&mut self, access: &SessionAccess, method: &str, taskhash: &str) {
        if access.can_write() {
            self.pending.push((method.into(), taskhash.into()));
        }
    }

    pub(crate) async fn flush(
        &mut self,
        pool: &PgPool,
        access: &SessionAccess,
    ) -> Result<(), CommandError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        self.pending.sort_unstable();
        self.pending.dedup();
        let keys: Vec<_> = self
            .pending
            .iter()
            .map(|(method, taskhash)| (method.as_ref(), taskhash.as_ref()))
            .collect();
        let mut tx = begin_write(pool).await?;
        hashequiv::touch(&mut tx, access.domain_id, &keys, hashequiv::TOUCH_INTERVAL)
            .await
            .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)?;
        self.pending.clear();
        Ok(())
    }
}

pub(crate) async fn execute(
    pool: &PgPool,
    access: &SessionAccess,
    refresh: &mut Refresh,
    extended: bool,
    command: &str,
    args: &Value,
) -> Result<Value, CommandError> {
    match command {
        "ping" => Ok(json!({"alive": true})),
        // There is no background upstream; all reports commit synchronously.
        "backfill-wait" => Ok(json!({"tasks": 0})),
        "get" => {
            let method = token(args, "method")?;
            let taskhash = token(args, "taskhash")?;
            let all = match args.get("all") {
                None => false,
                Some(value) => value.as_bool().ok_or(CommandError::Invalid("all"))?,
            };
            if all {
                let mut tx = begin_lookup(pool, access).await?;
                let row = hashequiv::get_task_output(&mut tx, access.domain_id, method, taskhash)
                    .await
                    .map_err(storage_error)?;
                tx.commit().await.map_err(storage_error)?;
                if row.is_some() {
                    refresh.push(access, method, taskhash);
                }
                Ok(row.map_or(Value::Null, |row| detailed(method, row)))
            } else {
                Ok(get(pool, access, refresh, method, taskhash)
                    .await?
                    .map_or(Value::Null, |unihash| mapping(method, taskhash, &unihash)))
            }
        }
        "get-outhash" => {
            let method = token(args, "method")?;
            // The request carries a task signature, but the result identifies
            // the canonical report for the output, not the querying task.
            token(args, "taskhash")?;
            let outhash = token(args, "outhash")?;
            Ok(get_outhash(pool, access, method, outhash)
                .await?
                .map_or(Value::Null, |row| detailed(method, row)))
        }
        "report" => report(pool, access, extended, args).await,
        "report-equiv" => {
            if !access.can_write() {
                return Err(CommandError::Invalid("read-only session"));
            }
            let method = token(args, "method")?;
            let taskhash = token(args, "taskhash")?;
            let unihash = reported_unihash(args, extended)?;
            let mut tx = begin_write(pool).await?;
            let effective =
                hashequiv::report_equiv(&mut tx, access.domain_id, method, taskhash, unihash)
                    .await
                    .map_err(storage_error)?;
            tx.commit().await.map_err(storage_error)?;
            Ok(mapping(method, taskhash, &effective))
        }
        _ => Err(CommandError::Unsupported),
    }
}

async fn report(
    pool: &PgPool,
    access: &SessionAccess,
    extended: bool,
    args: &Value,
) -> Result<Value, CommandError> {
    let method = token(args, "method")?;
    let taskhash = token(args, "taskhash")?;
    let outhash = token(args, "outhash")?;
    let unihash = reported_unihash(args, extended)?;
    if !access.can_write() {
        let known = get_outhash(pool, access, method, outhash).await?;
        return Ok(mapping(
            method,
            taskhash,
            known.as_ref().map_or(unihash, |row| &row.unihash),
        ));
    }
    let mut provenance = Map::new();
    for key in PROVENANCE {
        if let Some(value) = args.get(key) {
            provenance.insert(key.into(), value.clone());
        }
    }
    let source = (!provenance.is_empty()).then_some(Value::Object(provenance));

    let mut tx = begin_write(pool).await?;
    let effective = hashequiv::report(
        &mut tx,
        access.domain_id,
        OutputReport {
            method,
            taskhash,
            outhash,
            unihash,
            source: source.as_ref(),
        },
    )
    .await
    .map_err(storage_error)?;
    tx.commit().await.map_err(storage_error)?;
    Ok(mapping(method, taskhash, &effective))
}

fn token<'a>(args: &'a Value, key: &'static str) -> Result<&'a str, CommandError> {
    let value = text(args, key)?;
    if !stream_token(value) {
        return Err(CommandError::Invalid(key));
    }
    Ok(value)
}

fn reported_unihash(args: &Value, extended: bool) -> Result<&str, CommandError> {
    if !extended {
        return token(args, "unihash");
    }
    args.get("unihash")
        .and_then(Value::as_str)
        .filter(|hash| {
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
        .ok_or(CommandError::Invalid("Invalid unihash"))
}

pub(crate) fn stream_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_graphic())
}

async fn begin_lookup(
    pool: &PgPool,
    access: &SessionAccess,
) -> Result<PgTransaction<'static>, CommandError> {
    let mut tx = begin_read(pool).await?;
    if access.scope.is_some() {
        access.ancestors(&mut tx).await?;
    }
    Ok(tx)
}

async fn get_outhash(
    pool: &PgPool,
    access: &SessionAccess,
    method: &str,
    outhash: &str,
) -> Result<Option<OutputMapping>, CommandError> {
    let mut tx = begin_lookup(pool, access).await?;
    let row = hashequiv::get_outhash(&mut tx, access.domain_id, method, outhash)
        .await
        .map_err(storage_error)?;
    tx.commit().await.map_err(storage_error)?;
    Ok(row)
}

pub(crate) async fn get(
    pool: &PgPool,
    access: &SessionAccess,
    refresh: &mut Refresh,
    method: &str,
    taskhash: &str,
) -> Result<Option<String>, CommandError> {
    let mut tx = begin_lookup(pool, access).await?;
    let unihash = hashequiv::get(&mut tx, access.domain_id, method, taskhash)
        .await
        .map_err(storage_error)?;
    tx.commit().await.map_err(storage_error)?;
    if unihash.is_some() {
        refresh.push(access, method, taskhash);
    }
    Ok(unihash)
}

pub(crate) async fn exists(
    pool: &PgPool,
    access: &SessionAccess,
    unihash: &str,
) -> Result<bool, CommandError> {
    let mut tx = begin_lookup(pool, access).await?;
    let exists = hashequiv::exists(&mut tx, access.domain_id, unihash)
        .await
        .map_err(storage_error)?;
    tx.commit().await.map_err(storage_error)?;
    Ok(exists)
}

fn mapping(method: &str, taskhash: &str, unihash: &str) -> Value {
    json!({"method": method, "taskhash": taskhash, "unihash": unihash})
}

fn detailed(method: &str, row: OutputMapping) -> Value {
    let date = row.created_at.date();
    let time = row.created_at.time();
    let created = format!(
        "{date} {:02}:{:02}:{:02}.{:06}",
        time.hour(),
        time.minute(),
        time.second(),
        time.microsecond()
    );
    let mut fields = Map::from_iter([
        ("id".into(), json!(row.id)),
        ("method".into(), json!(method)),
        ("taskhash".into(), Value::String(row.taskhash)),
        ("unihash".into(), Value::String(row.unihash)),
        ("outhash".into(), Value::String(row.outhash)),
        ("created".into(), Value::String(created)),
    ]);
    let mut source = match row.source {
        Some(Value::Object(map)) => map,
        _ => Map::new(),
    };
    for key in PROVENANCE {
        fields.insert(key.into(), source.remove(key).unwrap_or(Value::Null));
    }
    Value::Object(fields)
}

#[derive(Default, Clone, Copy)]
pub(crate) struct Stats {
    count: u64,
    total: f64,
    max: f64,
    mean: f64,
    squared_deviations: f64,
}

impl Stats {
    pub(crate) fn record(&mut self, elapsed: f64) {
        self.count = self.count.saturating_add(1);
        self.total += elapsed;
        self.max = self.max.max(elapsed);
        let previous_delta = elapsed - self.mean;
        self.mean += previous_delta / self.count as f64;
        self.squared_deviations += previous_delta * (elapsed - self.mean);
    }

    pub(crate) fn response(self) -> Value {
        let stdev = if self.count < 2 {
            0.0
        } else {
            (self.squared_deviations / (self.count - 1) as f64)
                .max(0.0)
                .sqrt()
        };
        json!({"requests": {
            "num": self.count,
            "total_time": self.total,
            "max_time": self.max,
            "average": self.mean,
            "stdev": stdev
        }})
    }
}
