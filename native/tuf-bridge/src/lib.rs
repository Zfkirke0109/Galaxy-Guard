//! JNI bridge from the app to the tough TUF client (issue 03).
//!
//! One entry point refreshes the trusted metadata once and returns the verified bytes of each requested target,
//! so a catalog and its record files come from one trusted state. Every download
//! goes through a Java `TufBridge.Fetcher` supplied by the caller, so the app keeps its own network policy, and
//! nothing in this library opens a connection. Trusted metadata persists in the caller's datastore directory,
//! which tough uses for rollback and freeze checks; the newest verified root there is the anchor for the next
//! refresh, so a client never falls back to an older root after a restart. A clock that went back is judged by the
//! last refresh that verified, not by the last one that was tried.

use std::fmt;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use futures::StreamExt;
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{Global, JByteArray, JClass, JObject, JObjectArray, JString, JThrowable, JValue};
use jni::sys::jlong;
use jni::{Env, EnvUnowned, JavaVM, jni_sig, jni_str};
use tough::error::Error as ToughError;
use tough::{
    Bytes, Limits, RepositoryLoader, TargetName, Transport, TransportError, TransportErrorKind, TransportStream,
    async_trait,
};
use url::Url;

/// Metadata size limits for a phone. The catalog and record files are targets, bounded by the caller's cap.
const LIMITS: Limits = Limits {
    max_root_size: 256 * 1024,
    max_targets_size: 4 * 1024 * 1024,
    max_timestamp_size: 64 * 1024,
    max_snapshot_size: 1024 * 1024,
    max_root_updates: 32,
};

/// Why a refresh or fetch failed. The kind is a stable string for the app; the detail is for logs.
#[derive(Debug)]
enum Failure {
    /// An argument from the app was unusable.
    InvalidArgument(String),
    /// The target is not listed in trusted targets metadata.
    NotListed(String),
    /// The listed target is larger than the caller allows.
    TooLarge(u64, u64),
    /// The app's fetcher threw, or returned more bytes than allowed.
    Transport(ToughError),
    /// Metadata or target bytes failed TUF verification, or the repository lacks a required file.
    Rejected(ToughError),
    /// Trusted metadata has expired: a freeze attack, or a repository that stopped re-signing.
    Expired(ToughError),
    /// The device clock reads earlier than it did when the last refresh that verified began.
    Clock(ToughError),
    /// The local runtime could not start, or the time of the last verified refresh could not be read or kept.
    Internal(String),
}

impl Failure {
    fn kind(&self) -> &'static str {
        match self {
            Failure::InvalidArgument(_) => "invalid_argument",
            Failure::NotListed(_) => "not_listed",
            Failure::TooLarge(..) => "too_large",
            Failure::Transport(_) => "transport",
            Failure::Rejected(_) => "rejected",
            Failure::Expired(_) => "expired",
            Failure::Clock(_) => "clock",
            Failure::Internal(_) => "internal",
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::InvalidArgument(why) | Failure::Internal(why) => f.write_str(why),
            Failure::NotListed(name) => write!(f, "{name} is not a listed target"),
            Failure::TooLarge(length, cap) => write!(f, "listed length {length} exceeds the cap of {cap} bytes"),
            Failure::Transport(error) | Failure::Rejected(error) | Failure::Expired(error) | Failure::Clock(error) => {
                write!(f, "{error}")
            }
        }
    }
}

/// Routes tough's downloads to the app's `Fetcher.fetch(String url, long maxBytes)`.
#[derive(Clone)]
struct JavaTransport {
    vm: Arc<JavaVM>,
    fetcher: Arc<Global<JObject<'static>>>,
    max_bytes: u64,
    /// Set when the fetcher itself failed. tough also reports some verification failures (a target longer than
    /// its listing) as transport errors, so this flag, not the error variant, decides the failure kind.
    failed: Arc<AtomicBool>,
}

impl fmt::Debug for JavaTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JavaTransport").field("max_bytes", &self.max_bytes).finish()
    }
}

/// What the Java fetcher returned.
enum Fetched {
    Found(Vec<u8>),
    NotFound,
}

#[derive(Debug)]
struct FetchFailure(String);

impl From<jni::errors::Error> for FetchFailure {
    fn from(error: jni::errors::Error) -> Self {
        FetchFailure(error.to_string())
    }
}

impl JavaTransport {
    /// Calls the Java fetcher on this thread. A Java exception becomes an error and is cleared.
    fn call(&self, url: &str) -> Result<Fetched, FetchFailure> {
        self.vm.attach_current_thread(|env| -> Result<Fetched, FetchFailure> {
            let url = env.new_string(url)?;
            let reply = env.call_method(
                self.fetcher.as_obj(),
                jni_str!("fetch"),
                jni_sig!("(Ljava/lang/String;J)[B"),
                &[JValue::Object(&url), JValue::Long(i64::try_from(self.max_bytes).unwrap_or(i64::MAX))],
            );
            let value = match reply {
                Ok(value) => value,
                Err(jni::errors::Error::JavaException) => {
                    let thrown = env.exception_occurred();
                    env.exception_clear();
                    let detail = match thrown {
                        Some(thrown) => describe(env, &thrown),
                        None => "the fetcher threw".to_string(),
                    };
                    return Err(FetchFailure(detail));
                }
                Err(error) => return Err(error.into()),
            };
            let object = value.l()?;
            if object.is_null() {
                return Ok(Fetched::NotFound);
            }
            let array = env.cast_local::<JByteArray>(object)?;
            Ok(Fetched::Found(env.convert_byte_array(&array)?))
        })
    }
}

/// `Throwable.toString()`, or a fixed text if even that fails.
fn describe(env: &mut Env, thrown: &JThrowable) -> String {
    let text = env
        .call_method(thrown, jni_str!("toString"), jni_sig!("()Ljava/lang/String;"), &[])
        .and_then(|value| value.l())
        .and_then(|object| env.cast_local::<JString>(object))
        .and_then(|string| string.try_to_string(env));
    env.exception_clear();
    text.unwrap_or_else(|_| "the fetcher threw".to_string())
}

#[async_trait]
impl Transport for JavaTransport {
    async fn fetch(&self, url: Url) -> Result<TransportStream, TransportError> {
        let fetched = self.call(url.as_str());
        match fetched {
            Ok(Fetched::Found(bytes)) if bytes.len() as u64 <= self.max_bytes => {
                let chunk: Result<Bytes, TransportError> = Ok(Bytes::from(bytes));
                Ok(Box::pin(futures::stream::iter([chunk])))
            }
            Ok(Fetched::Found(_)) => {
                self.failed.store(true, Ordering::Relaxed);
                Err(TransportError::new_with_cause(
                    TransportErrorKind::Other,
                    url,
                    format!("the fetcher returned more than {} bytes", self.max_bytes),
                ))
            }
            // Not found ends the walk through root versions, so it is not a fetcher failure.
            Ok(Fetched::NotFound) => Err(TransportError::new(TransportErrorKind::FileNotFound, url)),
            Err(FetchFailure(detail)) => {
                self.failed.store(true, Ordering::Relaxed);
                Err(TransportError::new_with_cause(TransportErrorKind::Other, url, detail))
            }
        }
    }
}

struct Request {
    shipped_root: Vec<u8>,
    datastore: PathBuf,
    metadata_base_url: Url,
    targets_base_url: Url,
    targets: Vec<TargetName>,
    max_target_bytes: u64,
}

fn https_url(text: &str) -> Result<Url, Failure> {
    // tough joins relative paths onto the base, which needs a trailing slash.
    let text = if text.ends_with('/') { text.to_string() } else { format!("{text}/") };
    let url = Url::parse(&text).map_err(|e| Failure::InvalidArgument(format!("bad URL {text}: {e}")))?;
    if url.scheme() != "https" {
        return Err(Failure::InvalidArgument(format!("{text} is not an https URL")));
    }
    Ok(url)
}

/// Version in the `signed` part of a root, without verifying it.
fn root_version(bytes: &[u8]) -> Option<u64> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    value.get("signed")?.get("version")?.as_u64()
}

/// The newest root to start from: the one tough persisted after verifying it, when it is newer than the shipped
/// root. tough verifies the chain from whichever root it is given.
fn anchor(shipped: &[u8], datastore: &Path) -> Vec<u8> {
    let shipped_version = root_version(shipped).unwrap_or(0);
    match std::fs::read(datastore.join("root.json")) {
        Ok(persisted) if root_version(&persisted).is_some_and(|v| v > shipped_version) => persisted,
        _ => shipped.to_vec(),
    }
}

/// The file in which tough notes the time at the start of every refresh, before it has verified anything. It refuses
/// a clock that reads earlier than the time in there.
const NOTED_TIME: &str = "latest_known_time.json";

/// When the last refresh that verified began. tough keeps every role as `NAME.json`, so no role has this file name.
const VERIFIED_TIME: &str = "verified_time";

/// Puts tough's note back to the last refresh that verified, or removes it if none has. Otherwise one refresh while
/// the clock ran ahead, even one that failed, would stop all later ones until that time had come. Metadata verify
/// only until they expire, so a clock that ran ahead holds later refreshes back until then at most.
fn restore_verified_time(datastore: &Path) -> io::Result<()> {
    let noted = datastore.join(NOTED_TIME);
    match std::fs::read(datastore.join(VERIFIED_TIME)) {
        Ok(time) => std::fs::write(noted, time),
        Err(error) if error.kind() == ErrorKind::NotFound => match std::fs::remove_file(noted) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        },
        Err(error) => Err(error),
    }
}

/// Keeps the time tough noted for a refresh whose metadata have verified. It is a copy, because tough compares the
/// clock with its own file again for every target. The file is replaced as a whole, so a process that ends here leaves
/// either time, not half of one.
fn keep_verified_time(datastore: &Path) -> io::Result<()> {
    let partial = datastore.join(format!("{VERIFIED_TIME}.partial"));
    std::fs::copy(datastore.join(NOTED_TIME), &partial)?;
    std::fs::rename(partial, datastore.join(VERIFIED_TIME))
}

/// The failure kind of a tough error. A failed fetcher decides first, because tough reports some verification
/// failures (a target longer than its listing) as transport errors.
fn classify(error: ToughError, fetcher_failed: bool) -> Failure {
    match error {
        _ if fetcher_failed => Failure::Transport(error),
        ToughError::ExpiredMetadata { .. } => Failure::Expired(error),
        ToughError::SystemTimeSteppedBackward { .. } => Failure::Clock(error),
        _ => Failure::Rejected(error),
    }
}

/// The datastore files of the top-level roles, in the order `trustedExpiry` reports them.
const ROLE_FILES: [&str; 4] = ["root.json", "timestamp.json", "snapshot.json", "targets.json"];

/// `signed.expires` of a metadata file that tough persisted after verifying it.
fn expires(bytes: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    Some(value.get("signed")?.get("expires")?.as_str()?.to_string())
}

fn refresh_and_fetch(request: Request, transport: JavaTransport) -> Result<Vec<Vec<u8>>, Failure> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|e| Failure::Internal(format!("runtime: {e}")))?;
    std::fs::create_dir_all(&request.datastore)
        .map_err(|e| Failure::InvalidArgument(format!("datastore {}: {e}", request.datastore.display())))?;
    let time_failure = |e: io::Error| Failure::Internal(format!("time of the last verified refresh: {e}"));
    restore_verified_time(&request.datastore).map_err(time_failure)?;
    let root = anchor(&request.shipped_root, &request.datastore);
    let fetcher_failed = Arc::clone(&transport.failed);
    let failure = |error: ToughError| classify(error, fetcher_failed.load(Ordering::Relaxed));
    runtime.block_on(async {
        let repository = RepositoryLoader::new(&root, request.metadata_base_url, request.targets_base_url)
            .transport(transport)
            .datastore(&request.datastore)
            .limits(LIMITS)
            .load()
            .await
            .map_err(failure)?;
        keep_verified_time(&request.datastore).map_err(time_failure)?;
        // Every target is listed and within the cap before anything is downloaded. find_target walks
        // delegations the way read_target does.
        for target in &request.targets {
            let listed = repository
                .targets()
                .signed
                .find_target(target, false)
                .map_err(|_| Failure::NotListed(target.raw().to_string()))?;
            if listed.length > request.max_target_bytes {
                return Err(Failure::TooLarge(listed.length, request.max_target_bytes));
            }
        }
        let mut fetched = Vec::with_capacity(request.targets.len());
        for target in &request.targets {
            let mut stream = repository
                .read_target(target)
                .await
                .map_err(failure)?
                .ok_or_else(|| Failure::NotListed(target.raw().to_string()))?;
            // tough checks the listed length and hashes as the stream ends; nothing is returned unless it does.
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                bytes.extend_from_slice(&chunk.map_err(failure)?);
            }
            fetched.push(bytes);
        }
        Ok(fetched)
    })
}

fn throw(env: &mut Env, failure: &Failure) -> jni::errors::Result<()> {
    let kind = env.new_string(failure.kind())?;
    let detail = env.new_string(failure.to_string())?;
    let exception = env.new_object(
        jni_str!("com/zfkirke0109/threatscanner/update/TufBridge$TufException"),
        jni_sig!("(Ljava/lang/String;Ljava/lang/String;)V"),
        &[JValue::Object(&kind), JValue::Object(&detail)],
    )?;
    let exception = env.cast_local::<JThrowable>(exception)?;
    env.throw(exception)
}

/// `static native byte[][] refreshAndFetch(byte[] shippedRoot, String datastoreDir, String metadataBaseUrl,
/// String targetsBaseUrl, String[] targetNames, long maxTargetBytes, Fetcher fetcher) throws TufException`
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_zfkirke0109_threatscanner_update_TufBridge_refreshAndFetch<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    shipped_root: JByteArray<'caller>,
    datastore: JString<'caller>,
    metadata_base_url: JString<'caller>,
    targets_base_url: JString<'caller>,
    target_names: JObjectArray<'caller, JString<'caller>>,
    max_target_bytes: jlong,
    fetcher: JObject<'caller>,
) -> JObjectArray<'caller, JByteArray<'caller>> {
    unowned_env
        .with_env(|env| -> jni::errors::Result<JObjectArray<'caller, JByteArray<'caller>>> {
            let parsed = (|| -> Result<Request, Failure> {
                let text = |env: &mut Env, value: &JString, name: &str| {
                    if value.is_null() {
                        return Err(Failure::InvalidArgument(format!("{name} is null")));
                    }
                    value.try_to_string(env).map_err(|e| Failure::InvalidArgument(format!("{name}: {e}")))
                };
                if shipped_root.is_null() || fetcher.is_null() || target_names.is_null() {
                    return Err(Failure::InvalidArgument("shippedRoot, targetNames and fetcher are required".into()));
                }
                let max_target_bytes = u64::try_from(max_target_bytes)
                    .ok()
                    .filter(|&cap| cap > 0)
                    .ok_or_else(|| Failure::InvalidArgument("maxTargetBytes must be positive".into()))?;
                let count = target_names
                    .len(env)
                    .map_err(|e| Failure::InvalidArgument(format!("targetNames: {e}")))?;
                let mut targets = Vec::with_capacity(count);
                for index in 0..count {
                    let element = target_names
                        .get_element(env, index)
                        .map_err(|e| Failure::InvalidArgument(format!("targetNames[{index}]: {e}")))?;
                    let target = text(env, &element, "targetNames element")?;
                    let name = TargetName::new(target.clone())
                        .map_err(|e| Failure::InvalidArgument(format!("target {target}: {e}")))?;
                    // Only canonical names: tough would quietly resolve "../catalog.json" to another name.
                    if name.resolved() != target || target.starts_with('/') {
                        return Err(Failure::InvalidArgument(format!("target {target} is not a canonical name")));
                    }
                    targets.push(name);
                }
                Ok(Request {
                    shipped_root: env
                        .convert_byte_array(&shipped_root)
                        .map_err(|e| Failure::InvalidArgument(format!("shippedRoot: {e}")))?,
                    datastore: PathBuf::from(text(env, &datastore, "datastoreDir")?),
                    metadata_base_url: https_url(&text(env, &metadata_base_url, "metadataBaseUrl")?)?,
                    targets_base_url: https_url(&text(env, &targets_base_url, "targetsBaseUrl")?)?,
                    targets,
                    max_target_bytes,
                })
            })();
            let outcome = parsed.and_then(|request| {
                let transport = JavaTransport {
                    vm: Arc::new(env.get_java_vm().map_err(|e| Failure::Internal(e.to_string()))?),
                    fetcher: Arc::new(env.new_global_ref(&fetcher).map_err(|e| Failure::Internal(e.to_string()))?),
                    max_bytes: [LIMITS.max_root_size, LIMITS.max_targets_size, LIMITS.max_snapshot_size,
                                LIMITS.max_timestamp_size, request.max_target_bytes]
                        .into_iter()
                        .max()
                        .unwrap_or(0),
                    failed: Arc::new(AtomicBool::new(false)),
                };
                refresh_and_fetch(request, transport)
            });
            match outcome {
                Ok(targets) => {
                    let array = JObjectArray::<JByteArray>::new(env, targets.len(), JByteArray::null())?;
                    for (index, bytes) in targets.iter().enumerate() {
                        let element = env.byte_array_from_slice(bytes)?;
                        array.set_element(env, index, &element)?;
                    }
                    Ok(array)
                }
                Err(failure) => {
                    throw(env, &failure)?;
                    Ok(JObjectArray::<JByteArray>::null())
                }
            }
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

/// `static native String[] trustedExpiry(String datastoreDir) throws TufException`
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_zfkirke0109_threatscanner_update_TufBridge_trustedExpiry<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    datastore: JString<'caller>,
) -> JObjectArray<'caller, JString<'caller>> {
    unowned_env
        .with_env(|env| -> jni::errors::Result<JObjectArray<'caller, JString<'caller>>> {
            if datastore.is_null() {
                throw(env, &Failure::InvalidArgument("datastoreDir is null".into()))?;
                return Ok(JObjectArray::<JString>::null());
            }
            let directory = match datastore.try_to_string(env) {
                Ok(text) => PathBuf::from(text),
                Err(e) => {
                    throw(env, &Failure::InvalidArgument(format!("datastoreDir: {e}")))?;
                    return Ok(JObjectArray::<JString>::null());
                }
            };
            let array = JObjectArray::<JString>::new(env, ROLE_FILES.len(), JString::null())?;
            for (index, file) in ROLE_FILES.iter().enumerate() {
                if let Some(text) = std::fs::read(directory.join(file)).ok().and_then(|bytes| expires(&bytes)) {
                    let element = env.new_string(text)?;
                    array.set_element(env, index, &element)?;
                }
            }
            Ok(array)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_prefers_a_newer_persisted_root() {
        let dir = std::env::temp_dir().join(format!("tuf-bridge-anchor-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let shipped = br#"{"signed":{"version":1}}"#;
        assert_eq!(anchor(shipped, &dir), shipped.to_vec());
        std::fs::write(dir.join("root.json"), br#"{"signed":{"version":3}}"#).unwrap();
        assert_eq!(root_version(&anchor(shipped, &dir)), Some(3));
        std::fs::write(dir.join("root.json"), b"not json").unwrap();
        assert_eq!(anchor(shipped, &dir), shipped.to_vec());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn expiry_comes_from_the_signed_part() {
        assert_eq!(expires(br#"{"signed":{"expires":"2099-12-31T00:00:00Z"}}"#).as_deref(), Some("2099-12-31T00:00:00Z"));
        assert_eq!(expires(br#"{"expires":"2099-12-31T00:00:00Z"}"#), None);
        assert_eq!(expires(b"not json"), None);
    }

    #[test]
    fn only_https_base_urls() {
        assert_eq!(https_url("https://example.invalid/metadata").unwrap().as_str(), "https://example.invalid/metadata/");
        assert!(matches!(https_url("http://example.invalid/"), Err(Failure::InvalidArgument(_))));
        assert!(matches!(https_url("file:///tmp/"), Err(Failure::InvalidArgument(_))));
    }
}
