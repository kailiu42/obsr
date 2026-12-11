use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Read as _, Write as _},
    path::{Path, PathBuf},
    sync::{Arc, Once},
    time::Duration,
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use keyring_core::{CredentialStore, Entry, Error as KeyringError};
use tokio::{
    task::spawn_blocking,
    time::{Instant, sleep, timeout},
};
use url::Url;

use super::{AuthError, token::TokenSet};
use crate::config::TokenMode;

const SERVICE: &str = "obsr-osc";
const KEYRING_TIMEOUT: Duration = Duration::from_secs(5);
const LOCK_WAIT: Duration = Duration::from_secs(60);
const LOCK_INTERVAL: Duration = Duration::from_millis(25);
const MAX_RECORD_BYTES: u64 = 3 * 1024 * 1024;
static FALLBACK_NOTICE: Once = Once::new();

pub(super) struct Store {
    dir: PathBuf,
    key: String,
    account: String,
    mode: TokenMode,
    #[cfg(test)]
    mock: Option<Arc<CredentialStore>>,
}

impl Store {
    pub fn new(dir: PathBuf, apiurl: &Url, mode: TokenMode) -> Self {
        let account = apiurl.as_str().to_owned();
        Self {
            key: URL_SAFE_NO_PAD.encode(account.as_bytes()),
            dir,
            account,
            mode,
            #[cfg(test)]
            mock: None,
        }
    }

    #[cfg(test)]
    pub fn set_test_store(&mut self, store: Arc<CredentialStore>) {
        self.mock = Some(store);
    }

    pub async fn get(&self) -> Result<Option<TokenSet>, AuthError> {
        if self.mode != TokenMode::Keyring
            && let Some(record) = self.read_file().await?
        {
            // A fallback record may be newer than a keyring entry left by a
            // failed or timed out write. Don't reuse the older refresh token.
            return decode(&record).map(Some);
        }
        if self.mode == TokenMode::File {
            return Ok(None);
        }
        match self.get_keyring().await {
            Ok(record) => Ok(record),
            Err(AuthError::KeyringUnavailable | AuthError::KeyringTimeout)
                if self.mode == TokenMode::Auto =>
            {
                warn_fallback();
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    pub async fn get_for_logout(&self) -> Result<Option<TokenSet>, AuthError> {
        let current = self.get().await?;
        if current.is_some() {
            return Ok(current);
        }
        match self.mode {
            TokenMode::Auto => Ok(None),
            TokenMode::File => self.get_keyring().await,
            TokenMode::Keyring => self.read_file().await?.as_deref().map(decode).transpose(),
        }
    }

    async fn get_keyring(&self) -> Result<Option<TokenSet>, AuthError> {
        self.keyring(None, |entry| optional_entry(entry.get_secret()))
            .await?
            .as_deref()
            .map(decode)
            .transpose()
    }

    // Call under the refresh lock so rotation is durable before another process can read it.
    pub async fn set(&self, value: &TokenSet) -> Result<(), AuthError> {
        let record = serde_json::to_vec(value).map_err(|_| AuthError::InvalidStore)?;
        let record = if self.mode == TokenMode::File {
            record
        } else {
            let shared = Arc::new(record);
            let copy = Arc::clone(&shared);
            let fallback = match self
                .keyring(Some(self.native_lock()), move |entry| {
                    entry.set_secret(&copy)
                })
                .await
            {
                Ok(()) if self.mode == TokenMode::Auto => return self.delete_file().await,
                Ok(()) => return Ok(()),
                Err(_) if self.mode == TokenMode::Auto => {
                    warn_fallback();
                    shared
                }
                Err(error) => return Err(error),
            };
            Arc::unwrap_or_clone(fallback)
        };
        self.write_file(record).await
    }

    pub async fn delete(&self) -> Result<(), AuthError> {
        let file = self.delete_file().await;
        let keyring = self.delete_keyring().await;
        file.and(keyring)
    }

    pub async fn discard(&self) -> Result<(), AuthError> {
        match self.mode {
            TokenMode::File => self.delete_file().await,
            TokenMode::Keyring => self.delete_keyring().await,
            TokenMode::Auto => self.delete().await,
        }
    }

    async fn delete_keyring(&self) -> Result<(), AuthError> {
        match self
            .keyring(Some(self.native_lock()), |entry| {
                optional_entry(entry.delete_credential()).map(|_| ())
            })
            .await
        {
            Ok(()) => Ok(()),
            Err(_) if self.mode != TokenMode::Keyring => {
                tracing::warn!("could not remove any token stored in the system keyring");
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    async fn keyring<T: Send + 'static>(
        &self,
        mutation_lock: Option<PathBuf>,
        operation: impl FnOnce(Entry) -> keyring_core::Result<T> + Send + 'static,
    ) -> Result<T, AuthError> {
        let account = self.account.clone();
        #[cfg(test)]
        let mock = self.mock.clone();
        let mut task = spawn_blocking(move || {
            // A backend may finish a write after its timeout. Prevent a newer
            // write from overtaking it and making an older refresh token current.
            let _guard = if let Some(path) = mutation_lock {
                let file = open_lock(&path).map_err(|_| AuthError::KeyringUnavailable)?;
                file.try_lock().map_err(|_| AuthError::KeyringUnavailable)?;
                Some(file)
            } else {
                None
            };
            #[cfg(test)]
            let store = mock.map_or_else(native_store, Ok);
            #[cfg(not(test))]
            let store = native_store();
            let store = store.map_err(|_| AuthError::KeyringUnavailable)?;
            let entry = Entry::new_in_store(&store, SERVICE, &account)
                .map_err(|_| AuthError::KeyringUnavailable)?;
            operation(entry).map_err(|_| AuthError::KeyringUnavailable)
        });
        match timeout(KEYRING_TIMEOUT, &mut task).await {
            Ok(result) => result.map_err(|_| AuthError::KeyringUnavailable)?,
            Err(_) => {
                // This stops queued operations; an active native call can't be cancelled.
                task.abort();
                Err(AuthError::KeyringTimeout)
            }
        }
    }

    pub async fn lock(&self) -> Result<File, AuthError> {
        let dir = self.dir.clone();
        let path = self.dir.join(format!("{}.lock", self.key));
        let file = disk(move || {
            secure_dir(&dir, true)?;
            open_lock(&path)
        })
        .await?;
        let start = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(TryLockError::Error(error)) => return Err(AuthError::StoreIo(error)),
                Err(TryLockError::WouldBlock) if start.elapsed() >= LOCK_WAIT => {
                    return Err(AuthError::LockTimeout);
                }
                Err(TryLockError::WouldBlock) => sleep(LOCK_INTERVAL).await,
            }
        }
    }

    fn record_path(&self) -> PathBuf {
        self.dir.join(format!("{}.json", self.key))
    }

    fn native_lock(&self) -> PathBuf {
        self.dir.join(format!("{}.keyring.lock", self.key))
    }

    async fn read_file(&self) -> Result<Option<Vec<u8>>, AuthError> {
        let dir = self.dir.clone();
        let path = self.record_path();
        disk(move || {
            if !secure_dir(&dir, false)? || !check_regular_file(&path)? {
                return Ok(None);
            }
            let file = match File::open(path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            };
            fix_file_mode(&file)?;
            let mut record = Vec::new();
            file.take(MAX_RECORD_BYTES + 1).read_to_end(&mut record)?;
            if record.len() as u64 > MAX_RECORD_BYTES {
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            Ok(Some(record))
        })
        .await
    }

    async fn write_file(&self, value: Vec<u8>) -> Result<(), AuthError> {
        let dir = self.dir.clone();
        let path = self.record_path();
        disk(move || {
            secure_dir(&dir, true)?;
            let mut builder = tempfile::Builder::new();
            #[cfg(unix)]
            builder.permissions(fs::Permissions::from_mode(0o600));
            let mut temp = builder.tempfile_in(dir)?;
            fix_file_mode(temp.as_file())?;
            temp.write_all(&value)?;
            temp.as_file().sync_all()?;
            temp.persist(path).map_err(|error| error.error)?;
            Ok(())
        })
        .await
    }

    async fn delete_file(&self) -> Result<(), AuthError> {
        let dir = self.dir.clone();
        let path = self.record_path();
        disk(move || {
            if !secure_dir(&dir, false)? {
                return Ok(());
            }
            match fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            }
        })
        .await
    }
}

pub(super) async fn read_client_secret(path: &Path) -> Result<String, AuthError> {
    let path = path.to_owned();
    spawn_blocking(move || {
        if !check_regular_file(&path).map_err(AuthError::SecretIo)? {
            return Err(AuthError::SecretIo(io::ErrorKind::NotFound.into()));
        }
        let file = File::open(path).map_err(AuthError::SecretIo)?;
        #[cfg(unix)]
        if file
            .metadata()
            .map_err(AuthError::SecretIo)?
            .permissions()
            .mode()
            & 0o7777
            != 0o600
        {
            return Err(AuthError::SecretPermissions);
        }
        let mut secret = String::new();
        file.take(MAX_RECORD_BYTES + 1)
            .read_to_string(&mut secret)
            .map_err(AuthError::SecretIo)?;
        if secret.len() as u64 > MAX_RECORD_BYTES {
            return Err(AuthError::SecretIo(io::ErrorKind::InvalidData.into()));
        }
        secret.truncate(secret.trim_end_matches(['\r', '\n']).len());
        Ok(secret)
    })
    .await
    .map_err(|_| AuthError::StorageTask)?
}

fn decode(record: &[u8]) -> Result<TokenSet, AuthError> {
    serde_json::from_slice(record).map_err(|_| AuthError::InvalidStore)
}

async fn disk<T: Send + 'static>(
    operation: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T, AuthError> {
    spawn_blocking(operation)
        .await
        .map_err(|_| AuthError::StorageTask)?
        .map_err(AuthError::StoreIo)
}

fn open_lock(path: &Path) -> io::Result<File> {
    check_regular_file(path)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options.open(path)?;
    fix_file_mode(&file)?;
    Ok(file)
}

fn check_regular_file(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(io::Error::from(io::ErrorKind::InvalidInput)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn secure_dir(dir: &Path, create: bool) -> io::Result<bool> {
    if create {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(dir)?;
    }
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound && !create => return Ok(false),
        Err(error) => return Err(error),
    };
    if !meta.is_dir() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    #[cfg(unix)]
    if meta.permissions().mode() & 0o7777 != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        tracing::warn!("corrected unsafe permissions on token directory");
    }
    Ok(true)
}

fn fix_file_mode(file: &File) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    #[cfg(unix)]
    if meta.permissions().mode() & 0o7777 != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        tracing::warn!("corrected unsafe permissions on token cache file");
    }
    Ok(())
}

fn optional_entry<T>(result: keyring_core::Result<T>) -> keyring_core::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(KeyringError::NoEntry) => Ok(None),
        Err(error) => Err(error),
    }
}

fn warn_fallback() {
    FALLBACK_NOTICE.call_once(|| {
        tracing::warn!("system keyring is unavailable; falling back to private token files");
    });
}

fn native_store() -> keyring_core::Result<Arc<CredentialStore>> {
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        zbus_secret_service_keyring_store::Store::new().map(|store| store as Arc<CredentialStore>)
    }
    #[cfg(target_os = "macos")]
    {
        apple_native_keyring_store::keychain::Store::new()
            .map(|store| store as Arc<CredentialStore>)
    }
    #[cfg(windows)]
    {
        windows_native_keyring_store::Store::new().map(|store| store as Arc<CredentialStore>)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "macos",
        windows,
    )))]
    {
        Err(KeyringError::NoStorageAccess(Box::new(io::Error::from(
            io::ErrorKind::Unsupported,
        ))))
    }
}
