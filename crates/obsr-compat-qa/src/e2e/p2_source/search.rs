use std::fs::File;
use std::io::Write;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Method, RequestBuilder, Response, StatusCode, Url, header};
use roxmltree::Document;
use serde::Deserialize;
use tokio::time::timeout;
use uuid::Uuid;

use super::bff::Browser;
use crate::e2e::Run;

const CONFIG: &str = "/configuration";
const BFF_SEARCH: &str = "/ui-api/v1/search";
const XML: &str = "application/xml";
const JSON: &str = "application/json";
const REQUEST_LIMIT: Duration = Duration::from_secs(20);
// Leave time within the step deadline for sessions, cleanup and one admin re-login.
const FIXTURE_LIMIT: Duration = Duration::from_secs(420);

impl Run {
    pub(in crate::e2e) async fn p2_search(&mut self) -> Result<()> {
        // The dispatcher's admin login validates the origin and ownership of the kind cluster.
        ensure!(
            !self.admin_token.is_empty(),
            "search requires the kind admin login"
        );
        let mut evidence = File::create(self.artifacts.join("p2-search-evidence.tsv"))
            .context("open search evidence")?;
        writeln!(
            evidence,
            "subject\tsurface\tkind\tcase\toffset\tstatus\texpected_total\ttotal\texpected_rows\trows\tdifference"
        )?;

        let fixture = Fixture::new();
        let mut undo = Vec::new();
        let (alice, bob) = tokio::join!(
            Browser::login_as(self, "alice", "OBSR_ALICE_PASSWORD"),
            Browser::login_as(self, "bob", "OBSR_BOB_PASSWORD"),
        );
        let check = match (&alice, &bob) {
            (Ok(alice), Ok(bob)) => timeout(
                FIXTURE_LIMIT,
                fixture.exercise(self, alice, bob, &mut evidence, &mut undo),
            )
            .await
            .context("search fixture timed out")
            .and_then(|result| result),
            (Err(error), _) => Err(anyhow::anyhow!("Alice browser login: {error:#}")),
            (_, Err(error)) => Err(anyhow::anyhow!("Bob browser login: {error:#}")),
        };

        let (cleanup, alice_logout, bob_logout) =
            tokio::join!(restore(self, undo), logout(alice.ok()), logout(bob.ok()),);
        let failures: Vec<_> = [
            cleanup,
            alice_logout.context("Alice logout"),
            bob_logout.context("Bob logout"),
        ]
        .into_iter()
        .filter_map(Result::err)
        .map(|error| format!("{error:#}"))
        .collect();
        if failures.is_empty() {
            return check;
        }
        let cleanup = format!("search cleanup failed: {}", failures.join("; "));
        match check {
            Ok(()) => bail!(cleanup),
            Err(error) => Err(error.context(cleanup)),
        }
    }
}

async fn logout(browser: Option<Browser>) -> Result<()> {
    if let Some(browser) = browser {
        browser.logout().await?;
    }
    Ok(())
}

struct Fixture {
    prefix: String,
    private: String,
    underscore: String,
    comparison: String,
    retired: String,
    shared: String,
    private_package: String,
    underscore_package: String,
    comparison_package: String,
    retired_package: String,
    retired_child: String,
    literal_underscore: String,
    literal_percent: String,
}

impl Fixture {
    fn new() -> Self {
        let nonce = Uuid::new_v4().simple();
        let prefix = format!("obsr-e2e-search-{nonce}");
        let literal_underscore = format!("literal_probe-{nonce}");
        let literal_comparison = format!("literalXprobe-{nonce}");
        Self {
            private: format!("{prefix}-a-private"),
            underscore: format!("{prefix}-b-{literal_underscore}"),
            comparison: format!("{prefix}-c-{literal_comparison}"),
            retired: format!("{prefix}-d-retired"),
            shared: format!("{prefix}-shared"),
            private_package: format!("{prefix}-private"),
            underscore_package: format!("{prefix}-{literal_underscore}"),
            comparison_package: format!("{prefix}-{literal_comparison}"),
            retired_package: format!("{prefix}-retired-package"),
            retired_child: format!("{prefix}-retired-child"),
            literal_percent: format!("literal%probe-{nonce}"),
            literal_underscore,
            prefix,
        }
    }

    async fn exercise<'a>(
        &'a self,
        run: &Run,
        alice: &Browser,
        bob: &Browser,
        evidence: &mut File,
        undo: &mut Vec<Undo<'a>>,
    ) -> Result<()> {
        let (alice_token, bob_token) =
            tokio::try_join!(run.kind_token("writer-login"), run.reader_token())?;
        for (subject, bearer, other) in [
            ("alice", alice_token.as_str(), "bob"),
            ("bob", bob_token.as_str(), "alice"),
        ] {
            for (case, owner, expected) in [
                ("self", subject, StatusCode::OK),
                ("other", other, StatusCode::FORBIDDEN),
            ] {
                let probe = Probe {
                    subject,
                    surface: Surface::Xml,
                    kind: "token",
                    case,
                    offset: None,
                };
                let response = send(
                    run.client
                        .get(format!("{}/person/{owner}/token", run.api))
                        .bearer_auth(bearer),
                )
                .await?;
                // The person-token listing is intentionally checked without downloading its body.
                probe.status(evidence, &response, expected, None)?;
            }
        }

        if !read_anonymous(run).await? {
            undo.push(Undo::AnonymousOff);
            require_status(
                send(anonymous_request(run, true)).await?,
                StatusCode::OK,
                "enable anonymous reads",
            )?;
        }
        // Create the private project first; insert the public projects out of result order.
        for (project, access, reader) in [
            (
                self.private.as_str(),
                "disable",
                r#"<person userid="alice" role="reader"/>"#,
            ),
            (&self.comparison, "enable", ""),
            (&self.underscore, "enable", ""),
            (&self.retired, "enable", ""),
        ] {
            // Record intent before the write: a timeout can hide a committed response.
            undo.push(Undo::Project(project));
            put_xml(run.admin_request(Method::PUT, &format!("/source/{project}/_meta")), format!(
                "<project name=\"{project}\"><title>P2 search fixture</title><description/>{reader}<access><{access}/></access></project>"
            ), "create search project").await.with_context(|| format!("project {project}"))?;
        }
        for (project, name) in [
            (&self.private, &self.shared),
            (&self.private, &self.private_package),
            (&self.comparison, &self.shared),
            (&self.comparison, &self.comparison_package),
            (&self.underscore, &self.shared),
            (&self.underscore, &self.underscore_package),
            (&self.underscore, &self.retired_package),
            (&self.retired, &self.retired_child),
        ] {
            put_xml(run.admin_request(Method::PUT, &format!("/source/{project}/{name}/_meta")), format!(
                "<package project=\"{project}\" name=\"{name}\"><title>P2 search fixture</title><description/></package>"
            ), "create search package").await.with_context(|| format!("package {project}/{name}"))?;
        }
        for path in [
            format!("/source/{}/{}", self.underscore, self.retired_package),
            format!("/source/{}", self.retired),
        ] {
            require_status(
                send(run.admin_request(Method::DELETE, &path)).await?,
                StatusCode::OK,
                "delete search fixture",
            )
            .with_context(|| format!("target {path}"))?;
        }

        for viewer in [
            Viewer {
                label: "alice",
                bearer: Some(&alice_token),
                browser: Some(alice),
            },
            Viewer {
                label: "bob",
                bearer: Some(&bob_token),
                browser: Some(bob),
            },
            Viewer {
                label: "anonymous",
                bearer: None,
                browser: None,
            },
        ] {
            self.check_viewer(run, alice, &viewer, evidence).await?;
        }
        Ok(())
    }

    async fn check_viewer(
        &self,
        run: &Run,
        anonymous_client: &Browser,
        viewer: &Viewer<'_>,
        evidence: &mut File,
    ) -> Result<()> {
        // Fixture oracle: project name order, then package name within the project.
        // In particular, shared names in different projects are different identities.
        let projects = [
            project(&self.private),
            project(&self.underscore),
            project(&self.comparison),
        ];
        let packages = [
            package(&self.private, &self.private_package),
            package(&self.private, &self.shared),
            package(&self.underscore, &self.underscore_package),
            package(&self.underscore, &self.shared),
            package(&self.comparison, &self.comparison_package),
            package(&self.comparison, &self.shared),
        ];
        let private = viewer.label == "alice";
        let missing = format!("{}-missing", self.prefix);
        for (kind, visible, private_query, private_rows, literal_rows, deleted) in [
            (
                Kind::Project,
                &projects[usize::from(!private)..],
                self.private.as_str(),
                &projects[..usize::from(private)],
                &projects[1..2],
                &[self.retired.as_str()][..],
            ),
            (
                Kind::Package,
                &packages[2 * usize::from(!private)..],
                self.private_package.as_str(),
                &packages[..usize::from(private)],
                &packages[2..3],
                &[self.retired_package.as_str(), self.retired_child.as_str()][..],
            ),
        ] {
            for surface in [Surface::Xml, Surface::Bff] {
                let search = Search {
                    run,
                    anonymous_client,
                    viewer,
                    kind,
                    surface,
                };
                search.check_paging(evidence, &self.prefix, visible).await?;
                for (case, query, expected) in [
                    ("private-only", private_query, private_rows),
                    ("no-results", missing.as_str(), &[][..]),
                    ("literal-percent", self.literal_percent.as_str(), &[][..]),
                    (
                        "literal-underscore",
                        self.literal_underscore.as_str(),
                        literal_rows,
                    ),
                ] {
                    let _ = search
                        .check(evidence, case, query, None, expected.len(), expected)
                        .await?;
                }
                for (case, &query) in ["deleted", "deleted-child"].into_iter().zip(deleted) {
                    let _ = search.check(evidence, case, query, None, 0, &[]).await?;
                }
            }
        }
        Ok(())
    }
}

struct Viewer<'a> {
    label: &'static str,
    bearer: Option<&'a str>,
    browser: Option<&'a Browser>,
}

#[derive(Clone, Copy)]
enum Kind {
    Project,
    Package,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Package => "package",
        }
    }

    fn check_row(self, row: &Row<impl AsRef<str>>) -> Result<()> {
        ensure!(
            !row.name.as_ref().is_empty()
                && match self {
                    Self::Project => row.project.is_none(),
                    Self::Package => row
                        .project
                        .as_ref()
                        .is_some_and(|name| !name.as_ref().is_empty()),
                },
            "invalid search identity shape"
        );
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Row<T> {
    name: T,
    project: Option<T>,
}

impl Row<String> {
    fn borrowed(&self) -> Row<&str> {
        Row {
            name: &self.name,
            project: self.project.as_deref(),
        }
    }
}

fn project(name: &str) -> Row<&str> {
    Row {
        name,
        project: None,
    }
}

fn package<'a>(project: &'a str, name: &'a str) -> Row<&'a str> {
    Row {
        name,
        project: Some(project),
    }
}

struct Page {
    total: usize,
    rows: Vec<Row<String>>,
}

impl Page {
    fn xml(kind: Kind, body: &str) -> Result<Self> {
        let document = Document::parse(body).map_err(|_| anyhow::anyhow!("invalid search XML"))?;
        let root = document.root_element();
        ensure!(root.has_tag_name("collection"), "missing search collection");
        let total = root
            .attribute("matches")
            .and_then(|n| n.parse().ok())
            .context("invalid matches count")?;
        let mut rows = Vec::new();
        for item in root.children().filter(roxmltree::Node::is_element) {
            ensure!(
                item.has_tag_name(kind.name()),
                "wrong XML search identity element"
            );
            let row = Row {
                name: item
                    .attribute("name")
                    .context("missing XML search identity name")?
                    .to_owned(),
                project: item.attribute("project").map(str::to_owned),
            };
            kind.check_row(&row)?;
            rows.push(row);
        }
        Ok(Self { total, rows })
    }

    fn json(kind: Kind, body: &str) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WirePage {
            items: Vec<WireRow>,
            total: usize,
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireRow {
            name: String,
            // Require the key even for project results, which represent it as null.
            #[serde(deserialize_with = "Option::deserialize")]
            project: Option<String>,
        }

        let page: WirePage =
            serde_json::from_str(body).map_err(|_| anyhow::anyhow!("invalid search JSON"))?;
        let rows = page
            .items
            .into_iter()
            .map(|item| {
                let row = Row {
                    name: item.name,
                    project: item.project,
                };
                kind.check_row(&row)?;
                Ok(row)
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            total: page.total,
            rows,
        })
    }

    fn difference(&self, total: usize, rows: &[Row<&str>]) -> Option<Difference> {
        if self.total != total {
            return Some(Difference::Total);
        }
        if self.rows.len() != rows.len() {
            return Some(Difference::Count);
        }
        self.rows
            .iter()
            .zip(rows)
            .position(|(actual, expected)| actual.borrowed() != *expected)
            .map(Difference::Identity)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Difference {
    Total,
    Count,
    Identity(usize),
}

impl std::fmt::Display for Difference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Total => f.write_str("total"),
            Self::Count => f.write_str("row-count"),
            Self::Identity(index) => write!(f, "identity-at-{index}"),
        }
    }
}

#[derive(Clone, Copy)]
enum Surface {
    Xml,
    Bff,
}

impl Surface {
    fn name(self) -> &'static str {
        match self {
            Self::Xml => "xml",
            Self::Bff => "bff",
        }
    }
}

struct Probe {
    subject: &'static str,
    surface: Surface,
    kind: &'static str,
    case: &'static str,
    offset: Option<usize>,
}

impl Probe {
    fn label(&self) -> String {
        format!(
            "{}/{}/{}/{} offset {}",
            self.subject,
            self.surface.name(),
            self.kind,
            self.case,
            self.offset_label()
        )
    }

    fn offset_label(&self) -> String {
        self.offset.map_or_else(|| "-".into(), |n| n.to_string())
    }

    fn record(
        &self,
        evidence: &mut File,
        status: StatusCode,
        observation: std::fmt::Arguments<'_>,
    ) -> Result<()> {
        writeln!(
            evidence,
            "{}\t{}\t{}\t{}\t{}\t{}\t{observation}",
            self.subject,
            self.surface.name(),
            self.kind,
            self.case,
            self.offset_label(),
            status.as_u16()
        )?;
        Ok(())
    }

    fn status(
        &self,
        evidence: &mut File,
        response: &Response,
        expected: StatusCode,
        mime: Option<&str>,
    ) -> Result<()> {
        let status = response.status();
        let outcome = if status != expected {
            "status"
        } else if mime.is_some_and(|mime| !has_media_type(response, mime)) {
            "content-type"
        } else {
            "ok"
        };
        self.record(evidence, status, format_args!("-\t-\t-\t-\t{outcome}"))?;
        ensure!(
            outcome == "ok",
            "{}: {outcome} mismatch (HTTP {status}, expected {expected})",
            self.label()
        );
        Ok(())
    }
}

struct Search<'a> {
    run: &'a Run,
    anonymous_client: &'a Browser,
    viewer: &'a Viewer<'a>,
    kind: Kind,
    surface: Surface,
}

impl Search<'_> {
    async fn check_paging(
        &self,
        evidence: &mut File,
        query: &str,
        expected: &[Row<&str>],
    ) -> Result<()> {
        let unpaged = self
            .check(evidence, "all", query, None, expected.len(), expected)
            .await?;
        let mut stitched = Vec::with_capacity(if unpaged.is_some() { expected.len() } else { 0 });
        for (offset, item) in expected.iter().enumerate() {
            let page = self
                .check(
                    evidence,
                    "all",
                    query,
                    Some(offset),
                    expected.len(),
                    std::slice::from_ref(item),
                )
                .await?;
            stitched.extend(page.into_iter().flatten());
        }
        let _ = self
            .check(
                evidence,
                "out-of-range",
                query,
                Some(expected.len() + 5),
                expected.len(),
                &[],
            )
            .await?;
        ensure!(
            unpaged.is_none_or(|rows| stitched == rows),
            "{}/{}/{}: concatenated pages differ from unpaged results",
            self.viewer.label,
            self.surface.name(),
            self.kind.name()
        );
        Ok(())
    }

    async fn check(
        &self,
        evidence: &mut File,
        case: &'static str,
        query: &str,
        offset: Option<usize>,
        total: usize,
        rows: &[Row<&str>],
    ) -> Result<Option<Vec<Row<String>>>> {
        let kind = self.kind.name();
        let probe = Probe {
            subject: self.viewer.label,
            surface: self.surface,
            kind,
            case,
            offset,
        };
        let mut url = Url::parse(&self.run.api)?;
        {
            match self.surface {
                Surface::Xml => url.set_path(&format!("/search/{kind}/id")),
                Surface::Bff => url.set_path(BFF_SEARCH),
            }
            let mut params = url.query_pairs_mut();
            match self.surface {
                Surface::Xml => params.append_pair("match", &format!("contains(@name,'{query}')")),
                Surface::Bff => params.append_pair("kind", kind).append_pair("q", query),
            };
            if let Some(offset) = offset {
                params
                    .append_pair("limit", "1")
                    .append_pair("offset", &offset.to_string());
            }
        }
        let request = match self.surface {
            Surface::Xml => {
                let request = self.run.client.get(url);
                if let Some(bearer) = self.viewer.bearer {
                    request.bearer_auth(bearer)
                } else {
                    request
                }
            }
            Surface::Bff => {
                let path = format!(
                    "{BFF_SEARCH}?{}",
                    url.query().context("missing search query")?
                );
                self.viewer.browser.map_or_else(
                    || {
                        self.anonymous_client
                            .unauthenticated_request(Method::GET, &path)
                    },
                    |browser| browser.request(Method::GET, &path),
                )
            }
        };
        let response = send(request).await.with_context(|| probe.label())?;
        if matches!(self.surface, Surface::Xml) && self.viewer.bearer.is_none() {
            probe.status(evidence, &response, StatusCode::UNAUTHORIZED, Some(XML))?;
            return Ok(None);
        }
        let mime = match self.surface {
            Surface::Xml => XML,
            Surface::Bff => JSON,
        };
        let status = response.status();
        if status != StatusCode::OK || !has_media_type(&response, mime) {
            probe.status(evidence, &response, StatusCode::OK, Some(mime))?;
        }
        let page = async {
            let body = response.text().await.map_err(reqwest::Error::without_url)?;
            match self.surface {
                Surface::Xml => Page::xml(self.kind, &body),
                Surface::Bff => Page::json(self.kind, &body),
            }
        }
        .await;
        let page = match page {
            Ok(page) => page,
            Err(error) => {
                probe.record(
                    evidence,
                    status,
                    format_args!("{total}\t-\t{}\t-\tenvelope", rows.len()),
                )?;
                return Err(error.context(probe.label()));
            }
        };
        let difference = page.difference(total, rows);
        let outcome = difference
            .as_ref()
            .map_or_else(|| "ok".into(), ToString::to_string);
        probe.record(
            evidence,
            status,
            format_args!(
                "{total}\t{}\t{}\t{}\t{outcome}",
                page.total,
                rows.len(),
                page.rows.len()
            ),
        )?;
        ensure!(
            difference.is_none(),
            "{}: {outcome} mismatch (see search evidence)",
            probe.label()
        );
        Ok(Some(page.rows))
    }
}

async fn send(request: RequestBuilder) -> Result<Response> {
    // Run's API client and Browser's client both disable redirects and automatic retries.
    Ok(request
        .timeout(REQUEST_LIMIT)
        .send()
        .await
        .map_err(reqwest::Error::without_url)?)
}

fn has_media_type(response: &Response, mime: &str) -> bool {
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        == Some(mime)
}

fn require_status(response: Response, expected: StatusCode, operation: &str) -> Result<()> {
    let status = response.status();
    ensure!(
        status == expected,
        "{operation}: HTTP {status}, expected {expected}"
    );
    Ok(())
}

async fn put_xml(request: RequestBuilder, body: String, operation: &str) -> Result<()> {
    let response = send(request.header(header::CONTENT_TYPE, XML).body(body))
        .await
        .with_context(|| operation.to_owned())?;
    require_status(response, StatusCode::OK, operation)
}

async fn read_anonymous(run: &Run) -> Result<bool> {
    let response = send(run.admin_request(Method::GET, CONFIG))
        .await
        .context("read anonymous configuration")?;
    ensure!(
        response.status() == StatusCode::OK && has_media_type(&response, XML),
        "read anonymous configuration: unexpected response (HTTP {})",
        response.status()
    );
    let text = response.text().await.map_err(reqwest::Error::without_url)?;
    let document =
        Document::parse(&text).map_err(|_| anyhow::anyhow!("invalid configuration XML"))?;
    let root = document.root_element();
    ensure!(
        root.has_tag_name("configuration"),
        "missing configuration root"
    );
    let mut settings = root
        .children()
        .filter(|element| element.has_tag_name("anonymous"));
    let setting = settings.next().and_then(|element| element.text());
    ensure!(
        settings.next().is_none(),
        "duplicate anonymous configuration"
    );
    match setting {
        Some("on") => Ok(true),
        Some("off") => Ok(false),
        _ => bail!("missing or invalid anonymous configuration"),
    }
}

fn anonymous_request(run: &Run, enabled: bool) -> RequestBuilder {
    let setting = if enabled { "on" } else { "off" };
    run.admin_request(Method::PUT, CONFIG)
        .header(header::CONTENT_TYPE, XML)
        .body(format!(
            "<configuration><anonymous>{setting}</anonymous></configuration>"
        ))
}

enum Undo<'a> {
    Project(&'a str),
    AnonymousOff,
}

impl Undo<'_> {
    fn request(&self, run: &Run) -> RequestBuilder {
        match self {
            Self::Project(project) => {
                run.admin_request(Method::DELETE, &format!("/source/{project}?force=1"))
            }
            Self::AnonymousOff => anonymous_request(run, false),
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Project(project) => format!("delete project {project}"),
            Self::AnonymousOff => "restore anonymous configuration".into(),
        }
    }

    async fn apply(&self, run: &mut Run, refreshed: &mut bool) -> Result<()> {
        let mut response = send(self.request(run)).await?;
        if response.status() == StatusCode::UNAUTHORIZED && !*refreshed {
            drop(response);
            *refreshed = true;
            run.login_admin()
                .await
                .context("renew kind admin authorization for cleanup")?;
            response = send(self.request(run)).await?;
        }
        if matches!(self, Self::Project(_)) && response.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }
        require_status(response, StatusCode::OK, &self.label())?;
        if matches!(self, Self::AnonymousOff) {
            ensure!(
                !read_anonymous(run).await?,
                "anonymous configuration was not restored"
            );
        }
        Ok(())
    }
}

async fn restore(run: &mut Run, undo: Vec<Undo<'_>>) -> Result<()> {
    let mut failures = Vec::new();
    let mut refreshed = false;
    for change in undo.into_iter().rev() {
        if let Err(error) = change.apply(run, &mut refreshed).await {
            failures.push(format!("{}: {error:#}", change.label()));
        }
    }
    ensure!(failures.is_empty(), "{}", failures.join("; "));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_oracle_rejects_the_same_private_leak_in_both_surfaces() -> Result<()> {
        let xml = Page::xml(
            Kind::Project,
            r#"<collection matches="1"><project name="private"/></collection>"#,
        )?;
        let json = Page::json(
            Kind::Project,
            r#"{"total":1,"items":[{"name":"private","project":null}]}"#,
        )?;
        let expected = [project("public")];
        assert_eq!(xml.difference(1, &expected), Some(Difference::Identity(0)));
        assert_eq!(json.difference(1, &expected), Some(Difference::Identity(0)));
        Ok(())
    }

    #[test]
    fn rejects_collapsed_reordered_and_repeated_package_identities() -> Result<()> {
        let expected = [package("A", "shared"), package("B", "shared")];
        let collapsed = Page::xml(
            Kind::Package,
            r#"<collection matches="2"><package name="shared" project="A"/></collection>"#,
        )?;
        assert_eq!(collapsed.difference(2, &expected), Some(Difference::Count));
        let reordered = Page::json(
            Kind::Package,
            r#"{"total":2,"items":[{"name":"shared","project":"B"},{"name":"shared","project":"A"}]}"#,
        )?;
        assert_eq!(
            reordered.difference(2, &expected),
            Some(Difference::Identity(0))
        );
        let first_page_repeated = Page::xml(
            Kind::Package,
            r#"<collection matches="2"><package name="shared" project="A"/></collection>"#,
        )?;
        assert_eq!(
            first_page_repeated.difference(2, &expected[1..]),
            Some(Difference::Identity(0))
        );
        Ok(())
    }

    #[test]
    fn out_of_range_still_requires_the_unpaged_total() -> Result<()> {
        let drift = Page::json(
            Kind::Package,
            r#"{"total":1,"items":[{"name":"shared","project":"A"}]}"#,
        )?;
        assert_eq!(
            drift.difference(2, &[package("A", "shared")]),
            Some(Difference::Total)
        );
        let xml = Page::xml(Kind::Package, r#"<collection matches="0"/>"#)?;
        let json = Page::json(Kind::Package, r#"{"total":1,"items":[]}"#)?;
        assert_eq!(xml.difference(2, &[]), Some(Difference::Total));
        assert_eq!(json.difference(2, &[]), Some(Difference::Total));
        let valid = Page::xml(Kind::Package, r#"<collection matches="2"/>"#)?;
        assert_eq!(valid.difference(2, &[]), None);
        Ok(())
    }

    #[test]
    fn project_identity_requires_explicit_json_null_and_no_xml_project_attribute() {
        assert!(Page::json(Kind::Project, r#"{"items":[{"name":"public"}],"total":1}"#).is_err());
        assert!(
            Page::xml(
                Kind::Project,
                r#"<collection matches="1"><project name="public" project="other"/></collection>"#
            )
            .is_err()
        );
    }
}
