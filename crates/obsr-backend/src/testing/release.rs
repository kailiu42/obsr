//! Process-backed fixture for exercising the real manual Release pipeline.

mod protocol;

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::Serialize;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::OnceCell;
use tokio::time::timeout;

use protocol::{Command as Request, Reply};
pub use protocol::{ReleasePause, ReleaseScenario, ReleaseTarget};

const BUILD_TIMEOUT: Duration = Duration::from_secs(600);
const START_TIMEOUT: Duration = Duration::from_secs(60);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);
static EXECUTABLE: OnceCell<PathBuf> = OnceCell::const_new();

/// Failure to build, start, or communicate with the Release fixture process.
#[derive(Debug, thiserror::Error)]
#[error("release fixture {phase}: {source}")]
pub struct TestReleaseError {
    phase: &'static str,
    #[source]
    source: io::Error,
}

impl TestReleaseError {
    fn new(phase: &'static str, source: io::Error) -> Self {
        Self { phase, source }
    }

    fn protocol(phase: &'static str, message: impl Into<String>) -> Self {
        Self::new(phase, io::Error::other(message.into()))
    }
}

/// Runs real source and repository storage, a signer, and the release coordinator on loopback.
///
/// The fixture seeds the scenario in a fresh, migrated test database. Callers
/// configure permissions and drive Release through their own service or HTTP API.
/// Dropping the handle terminates the child; use [`Self::close`] to wait for it.
#[derive(Debug)]
pub struct TestRelease {
    scenario: ReleaseScenario,
    connection: Option<Connection>,
}

#[derive(Debug)]
struct Connection {
    child: Child,
    input: ChildStdin,
    output: Lines<BufReader<ChildStdout>>,
    // Own the volumes' parent directory even when the child must be killed.
    _dir: TempDir,
}

impl TestRelease {
    /// Starts the fixture in the caller's isolated, migrated PostgreSQL database.
    ///
    /// The first call in each test executable builds the workspace's
    /// `obsr-backend-server` example. No database URL is passed to Cargo or the
    /// example's command line; the child receives it on stdin.
    ///
    /// # Errors
    ///
    /// Returns an error if the build or startup fails or exceeds its deadline.
    pub async fn start(database_url: &str) -> Result<Self, TestReleaseError> {
        let executable = EXECUTABLE.get_or_try_init(build).await?;
        let mut connection = Connection::spawn(executable)?;
        let phase = "startup";
        let reply = deadline(phase, START_TIMEOUT, connection.exchange(database_url)).await?;
        let Reply::Ready(scenario) = reply else {
            return Err(response_error(phase, reply));
        };
        Ok(Self {
            scenario: *scenario,
            connection: Some(connection),
        })
    }

    /// Returns the seeded coordinates and token path.
    pub fn scenario(&self) -> &ReleaseScenario {
        &self.scenario
    }

    /// Arms the one-shot pause before the caller sends its Release request.
    ///
    /// # Errors
    ///
    /// Returns an error if the child cannot arm or acknowledge the pause.
    pub async fn arm(&mut self) -> Result<(), TestReleaseError> {
        let phase = "arm";
        match self.request(phase, Request::Arm).await? {
            Reply::Armed => Ok(()),
            reply => Err(response_error(phase, reply)),
        }
    }

    /// Waits until the claimed attempt has staged all targets and cannot yet settle.
    ///
    /// Drive the Release request concurrently with this call. Commit any
    /// competing database changes before resuming the attempt.
    ///
    /// # Errors
    ///
    /// Returns an error if the child exits or the attempt does not pause in time.
    pub async fn wait_paused(&mut self) -> Result<ReleasePause, TestReleaseError> {
        let phase = "wait for pause";
        match self.request(phase, Request::Wait).await? {
            Reply::Paused(pause) => Ok(pause),
            reply => Err(response_error(phase, reply)),
        }
    }

    /// Returns the withheld receipt to the coordinator, which revalidates and settles normally.
    ///
    /// # Errors
    ///
    /// Returns an error if the given attempt is not paused or cannot be resumed.
    pub async fn resume(&mut self, pause: ReleasePause) -> Result<(), TestReleaseError> {
        let phase = "resume";
        match self.request(phase, Request::Resume(pause)).await? {
            Reply::Resumed => Ok(()),
            reply => Err(response_error(phase, reply)),
        }
    }

    /// Reads the actual source file served for the indexed destination, if visible.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid target index, a storage failure, or lost transport.
    pub async fn source(&mut self, target: usize) -> Result<Option<Vec<u8>>, TestReleaseError> {
        self.bytes("read source", Request::Source(target)).await
    }

    /// Reads the actual RPM served for the indexed destination, if visible.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid target index, a storage failure, or lost transport.
    pub async fn binary(&mut self, target: usize) -> Result<Option<Vec<u8>>, TestReleaseError> {
        self.bytes("read binary", Request::Binary(target)).await
    }

    /// Stops the services and waits for the child to exit.
    ///
    /// # Errors
    ///
    /// Returns an error if the child does not acknowledge shutdown or cleanly exit.
    pub async fn close(mut self) -> Result<(), TestReleaseError> {
        let phase = "shutdown";
        let mut connection = self.take_connection(phase)?;
        let reply = deadline(
            phase,
            CONTROL_TIMEOUT,
            connection.exchange(&Request::Shutdown),
        )
        .await?;
        if !matches!(reply, Reply::Stopped) {
            return Err(response_error(phase, reply));
        }
        drop(connection.input);
        let status = deadline(phase, CONTROL_TIMEOUT, connection.child.wait()).await?;
        if !status.success() {
            return Err(TestReleaseError::protocol(
                phase,
                format!("child exited with {status}"),
            ));
        }
        Ok(())
    }

    async fn bytes(
        &mut self,
        phase: &'static str,
        request: Request,
    ) -> Result<Option<Vec<u8>>, TestReleaseError> {
        match self.request(phase, request).await? {
            Reply::Bytes(bytes) => Ok(bytes),
            reply => Err(response_error(phase, reply)),
        }
    }

    async fn request(
        &mut self,
        phase: &'static str,
        request: Request,
    ) -> Result<Reply, TestReleaseError> {
        // If cancelled mid-exchange, do not leave a paused child or allow a stale
        // response to be read by another call.
        let mut connection = self.take_connection(phase)?;
        let reply = deadline(phase, CONTROL_TIMEOUT, connection.exchange(&request)).await?;
        self.connection = Some(connection);
        Ok(reply)
    }

    fn take_connection(&mut self, phase: &'static str) -> Result<Connection, TestReleaseError> {
        self.connection
            .take()
            .ok_or_else(|| TestReleaseError::protocol(phase, "control connection is closed"))
    }
}

impl Connection {
    fn spawn(executable: &Path) -> Result<Self, TestReleaseError> {
        const PHASE: &str = "spawn";
        let dir = tempfile::tempdir().map_err(|error| TestReleaseError::new(PHASE, error))?;
        let mut child = Command::new(executable)
            .env_remove("OBSR_TEST_DATABASE_URL")
            .env("TMPDIR", dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // Startup errors on the wire must not expose the database URL.
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| TestReleaseError::new(PHASE, error))?;
        let input = child
            .stdin
            .take()
            .expect("fixture stdin was configured as a pipe");
        let output = child
            .stdout
            .take()
            .expect("fixture stdout was configured as a pipe");
        Ok(Self {
            child,
            input,
            output: BufReader::new(output).lines(),
            _dir: dir,
        })
    }

    async fn exchange(&mut self, request: &(impl Serialize + ?Sized)) -> io::Result<Reply> {
        let mut frame = serde_json::to_vec(request)?;
        frame.push(b'\n');
        self.input.write_all(&frame).await?;
        let reply = self.output.next_line().await?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "child closed its reply pipe")
        })?;
        // Do not include raw malformed frames, which could include credentials.
        serde_json::from_str(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid child reply"))
    }
}

fn response_error(phase: &'static str, reply: Reply) -> TestReleaseError {
    match reply {
        Reply::Failed(message) => TestReleaseError::protocol(phase, message),
        _ => TestReleaseError::protocol(phase, "unexpected child reply"),
    }
}

async fn deadline<T>(
    phase: &'static str,
    duration: Duration,
    operation: impl Future<Output = io::Result<T>>,
) -> Result<T, TestReleaseError> {
    timeout(duration, operation)
        .await
        .map_err(|_| TestReleaseError::new(phase, io::ErrorKind::TimedOut.into()))?
        .map_err(|error| TestReleaseError::new(phase, error))
}

async fn build() -> Result<PathBuf, TestReleaseError> {
    let phase = "build";
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var_os("CARGO");
    // Discover the executable via Cargo rather than assuming a target dir,
    // platform suffix, or configured build target.
    let output = deadline(
        phase,
        BUILD_TIMEOUT,
        Command::new(cargo.as_deref().unwrap_or_else(|| OsStr::new("cargo")))
            .current_dir(&workspace)
            .env_remove("OBSR_TEST_DATABASE_URL")
            .args([
                "build",
                "--locked",
                "-p",
                "obsr-backend-server",
                "--example",
                "release_fixture",
                "--message-format=json-render-diagnostics",
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await?;
    if !output.status.success() {
        return Err(TestReleaseError::protocol(
            phase,
            format!(
                "{}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find_map(|message| {
            if message["reason"] != "compiler-artifact"
                || message["target"]["name"] != "release_fixture"
            {
                return None;
            }
            message["executable"].as_str().map(PathBuf::from)
        })
        .ok_or_else(|| {
            TestReleaseError::protocol(phase, "Cargo did not report the fixture executable")
        })
}
