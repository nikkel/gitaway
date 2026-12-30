//! Decide whether you're on a profile's home network by making its SSH
//! server prove its identity.
//!
//! Reaching an address proves nothing: another network (a café, an office)
//! can use the same private addresses as your home. So gitaway connects to
//! the profile's `[home].ssh` address and runs the first part of an SSH
//! connection, the key exchange, where the server must sign the exchange with
//! its private host key. Only the real server can produce that signature.
//! gitaway then checks that the key is the one pinned in the profile, and
//! disconnects before any login.
//!
//! ```text
//! gitaway                                      [home].ssh
//!   |---- TCP connect (gives up after 200 ms) ---->|
//!   |<---------- SSH key exchange ---------------->|  server signs with its
//!   |  signature valid?        (russh checks)      |  private host key
//!   |  key == profile's host_key?  (we check)      |
//!   '-- disconnect, no login                       |
//! ```
//!
//! # Security notes
//!
//! - russh verifies the server's signature *before* it calls
//!   [`russh::client::Handler::check_server_key`] (checked in the 0.67.1
//!   source, and stated in its docs). A key only reaches us once its holder
//!   has proved it owns it.
//! - The client offers only the pinned key's type, so a server with several
//!   host keys must present the pinned one, and SHA-1 RSA signatures are
//!   never accepted.
//! - SSH certificates are never requested, and rejected if presented.
//! - Every failure, including a timeout, means "away". It never means "home".
//!   So does a profile with no pinned key yet.
//!
//! # Capturing the key
//!
//! [`capture`] runs the same key exchange over a stream through the tunnel
//! and returns the key the server proved it holds. WireGuard has already
//! authenticated the far end, so this is safe from any network, unlike
//! `ssh-keyscan` on an untrusted LAN.
//!
//! # Extending
//!
//! HTTPS-only servers (pinning a TLS certificate instead) would be a second
//! verifier with the same [`Verdict`] type, chosen by the profile.

use std::borrow::Cow;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use russh::client;
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PublicKeyOrCertificate};
use russh::{Preferred, SshId};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::config::profile::Home;
use crate::config::value::HostKey;

/// How long each stage of the check may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// Name lookup plus TCP connect. Away from home this is usually the whole
    /// cost of the check, so it's short.
    pub connect: Duration,
    /// The SSH key exchange, once connected. Longer, so a slow home server
    /// still has time to answer.
    pub exchange: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_millis(200),
            exchange: Duration::from_secs(1),
        }
    }
}

/// The result of a home check.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// The server proved it holds the pinned host key.
    Home,
    /// Anything else, with the reason.
    Away(AwayReason),
}

/// Why a home check decided you're away.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AwayReason {
    /// The connection was refused, or there's no route or no such host.
    #[error("couldn't connect: {0}")]
    Unreachable(String),
    /// Nothing answered in time.
    #[error("no answer within {} ms", .0.as_millis())]
    ConnectTimeout(Duration),
    /// Something answered, but the key exchange didn't finish in time.
    #[error("the SSH key exchange didn't finish within {} ms", .0.as_millis())]
    ExchangeTimeout(Duration),
    /// Something answered, but closed the connection before proving a key.
    /// OpenSSH does this to an address it's blocking.
    #[error("the server closed the connection before proving its host key")]
    Dropped,
    /// Something answered, but not with a valid SSH key exchange (including
    /// a bad signature).
    #[error("the SSH key exchange failed: {0}")]
    Handshake(String),
    /// The server offered a certificate instead of a plain host key.
    #[error("the server presented an SSH certificate; gitaway pins plain host keys")]
    Certificate,
    /// The profile has no host key yet, so home can't be recognised.
    #[error("no host key is pinned for the home server yet")]
    NotPinned,
    /// A real SSH server answered, proving it holds a *different* key. On a
    /// foreign network that's another machine at the same address; at home it
    /// means the server's key changed. Worth telling the user either way.
    #[error("a server answered with a different host key ({fingerprint})")]
    WrongKey {
        /// The fingerprint of the key it presented, for display.
        fingerprint: String,
    },
}

/// The check couldn't run at all. Distinct from [`Verdict::Away`], which
/// means it ran and the answer was no.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CheckError {
    /// The async runtime couldn't start.
    #[error("couldn't start the home check: {0}")]
    Runtime(io::Error),
}

/// Runs the home check with the default timeouts.
///
/// This blocks the calling thread. Don't call it from inside an async
/// runtime: use [`verify`] there instead.
pub fn check(home: &Home) -> Result<Verdict, CheckError> {
    check_with(home, Timeouts::default())
}

/// Runs the home check with the given timeouts. See [`check`].
pub fn check_with(home: &Home, timeouts: Timeouts) -> Result<Verdict, CheckError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(CheckError::Runtime)?;
    let verdict = runtime.block_on(verify(home, timeouts));
    // A name lookup that timed out may still be running on a background
    // thread. Don't wait for it.
    runtime.shutdown_background();
    Ok(verdict)
}

/// The home check, for callers already inside a tokio runtime.
pub async fn verify(home: &Home, timeouts: Timeouts) -> Verdict {
    let Some(pinned) = &home.host_key else {
        return Verdict::Away(AwayReason::NotPinned);
    };
    let address = (home.ssh.host.as_str(), home.ssh_port());
    let stream = match tokio::time::timeout(timeouts.connect, TcpStream::connect(address)).await {
        Err(_) => return Verdict::Away(AwayReason::ConnectTimeout(timeouts.connect)),
        Ok(Err(e)) => return Verdict::Away(AwayReason::Unreachable(e.to_string())),
        Ok(Ok(stream)) => stream,
    };
    let offered = signature_algorithms(pinned.algorithm());
    match exchange(stream, offered, timeouts.exchange).await {
        Exchange::Key(key) if pinned.matches(&key) => Verdict::Home,
        Exchange::Key(key) => Verdict::Away(AwayReason::WrongKey {
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        }),
        Exchange::Certificate => Verdict::Away(AwayReason::Certificate),
        Exchange::TimedOut => Verdict::Away(AwayReason::ExchangeTimeout(timeouts.exchange)),
        Exchange::Dropped => Verdict::Away(AwayReason::Dropped),
        Exchange::Failed(reason) => Verdict::Away(AwayReason::Handshake(reason)),
    }
}

/// Why a host key couldn't be captured.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CaptureError {
    /// The key exchange didn't finish in time.
    #[error("the SSH key exchange didn't finish within {} seconds", .0.as_secs())]
    Timeout(Duration),
    /// Not a valid SSH key exchange (including a bad signature).
    #[error("the SSH key exchange failed: {0}")]
    Handshake(String),
    /// The server offered a certificate instead of a plain host key.
    #[error("the server presented an SSH certificate; gitaway pins plain host keys")]
    Certificate,
}

/// Runs the key exchange over `stream` (a connection through the tunnel)
/// and returns the host key the server proved it holds.
///
/// Every key type gitaway can pin is offered, best first: Ed25519, then
/// ECDSA, then RSA with SHA-2. A server with several host keys presents the
/// first of these it has, and that's the one to pin, because the home check
/// later offers only that type. `prefer` puts one type first, so comparing
/// with an already pinned key compares like with like.
pub async fn capture<S>(
    stream: S,
    timeout: Duration,
    prefer: Option<Algorithm>,
) -> Result<HostKey, CaptureError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match exchange(stream, capture_algorithms(prefer), timeout).await {
        Exchange::Key(key) => Ok(HostKey::from(key)),
        Exchange::Certificate => Err(CaptureError::Certificate),
        Exchange::TimedOut => Err(CaptureError::Timeout(timeout)),
        Exchange::Dropped => Err(CaptureError::Handshake(
            "the server closed the connection".to_owned(),
        )),
        Exchange::Failed(reason) => Err(CaptureError::Handshake(reason)),
    }
}

/// The host key algorithms [`capture`] offers, in order.
fn capture_algorithms(prefer: Option<Algorithm>) -> Vec<Algorithm> {
    let mut all = vec![Algorithm::Ed25519];
    all.extend(
        [
            EcdsaCurve::NistP256,
            EcdsaCurve::NistP384,
            EcdsaCurve::NistP521,
        ]
        .map(|curve| Algorithm::Ecdsa { curve }),
    );
    all.extend(signature_algorithms(Algorithm::Rsa { hash: None }));
    let mut offered = prefer.map(signature_algorithms).unwrap_or_default();
    offered.retain(|algorithm| all.contains(algorithm));
    for algorithm in all {
        if !offered.contains(&algorithm) {
            offered.push(algorithm);
        }
    }
    offered
}

/// What an SSH key exchange showed.
enum Exchange {
    /// A plain host key, after russh verified the server's signature.
    Key(russh::keys::PublicKey),
    Certificate,
    TimedOut,
    /// The server closed the connection.
    Dropped,
    Failed(String),
}

/// Runs an SSH key exchange over `stream`, offering the `offered` host key
/// signature algorithms, and stops before any login.
async fn exchange<S>(stream: S, offered: Vec<Algorithm>, timeout: Duration) -> Exchange
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let seen = Arc::new(Mutex::new(None));
    let handler = KeyRecorder {
        seen: Arc::clone(&seen),
    };
    let connecting = client::connect_stream(client_config(offered), stream, handler);
    let outcome = tokio::time::timeout(timeout, connecting).await;
    let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).take();

    match (outcome, seen) {
        (Err(_), _) => Exchange::TimedOut,
        // Our handler always stops the connection, so `outcome` is an error
        // whenever a key was seen. What was seen decides.
        (Ok(_), Some(Seen::Key(key))) => Exchange::Key(key),
        (Ok(_), Some(Seen::Certificate)) => Exchange::Certificate,
        (Ok(Err(e)), None) if closed_by_server(&e) => Exchange::Dropped,
        (Ok(Err(e)), None) => Exchange::Failed(e.to_string()),
        (Ok(Ok(_)), None) => Exchange::Failed("the server's key was never checked".to_owned()),
    }
}

/// Whether `error` means the server hung up. Depending on timing, that shows
/// as an orderly close or as a reset.
fn closed_by_server(error: &russh::Error) -> bool {
    match error {
        russh::Error::Disconnect => true,
        russh::Error::IO(e) => matches!(
            e.kind(),
            io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::UnexpectedEof
        ),
        _ => false,
    }
}

/// Client settings: identify as gitaway (so server logs say what connected),
/// without a pre-release suffix because SSH allows no minus sign there. Offer
/// only the given host key algorithms, and never ask for certificates.
fn client_config(offered: Vec<Algorithm>) -> Arc<client::Config> {
    let preferred = Preferred {
        key: Cow::Owned(offered),
        host_key_certificates: Cow::Borrowed(&[]),
        ..Preferred::DEFAULT
    };
    let mut config = client::Config::default();
    config.client_id = SshId::Standard(Cow::Borrowed(concat!(
        "SSH-2.0-gitaway_",
        env!("CARGO_PKG_VERSION_MAJOR"),
        ".",
        env!("CARGO_PKG_VERSION_MINOR"),
        ".",
        env!("CARGO_PKG_VERSION_PATCH"),
    )));
    config.preferred = preferred;
    Arc::new(config)
}

/// The SSH signature algorithms to offer for a host key of this type. RSA
/// keys can sign with SHA-512 or SHA-256; SHA-1 (`ssh-rsa`) is deliberately
/// left out.
fn signature_algorithms(key_type: Algorithm) -> Vec<Algorithm> {
    match key_type {
        Algorithm::Rsa { .. } => vec![
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
        ],
        other => vec![other],
    }
}

/// What the server presented, recorded after russh verified the signature.
enum Seen {
    Key(russh::keys::PublicKey),
    Certificate,
}

/// A russh client handler that records the server's key and then stops.
struct KeyRecorder {
    seen: Arc<Mutex<Option<Seen>>>,
}

impl client::Handler for KeyRecorder {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let seen = match server_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => Seen::Key(key.clone()),
            PublicKeyOrCertificate::Certificate(_) => Seen::Certificate,
        };
        *self.seen.lock().unwrap_or_else(PoisonError::into_inner) = Some(seen);
        // Always stop here: the verdict comes from what was recorded, and
        // gitaway never wants to go on to log in.
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::HostPort;
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use std::time::Instant;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    fn ed25519(seed: u8) -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
    }

    fn home(port: u16, pinned: &PrivateKey) -> Home {
        Home {
            ssh: HostPort {
                host: "127.0.0.1".into(),
                port: Some(port),
            },
            host_key: Some(HostKey::from(pinned.public_key().clone())),
        }
    }

    fn fast() -> Timeouts {
        Timeouts {
            connect: Duration::from_millis(500),
            exchange: Duration::from_millis(500),
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// An SSH server on 127.0.0.1 with the given host keys. Returns its port.
    async fn ssh_server(keys: Vec<PrivateKey>) -> u16 {
        ssh_server_offering(keys, Preferred::DEFAULT).await
    }

    /// The same, supporting only the `preferred` algorithms.
    async fn ssh_server_offering(keys: Vec<PrivateKey>, preferred: Preferred) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut config = russh::server::Config::default();
        config.keys = keys;
        config.preferred = preferred;
        let config = Arc::new(config);
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let config = Arc::clone(&config);
                tokio::spawn(async move {
                    if let Ok(session) =
                        russh::server::run_stream(config, socket, super::tests_support::Server)
                            .await
                    {
                        let _ = session.await;
                    }
                });
            }
        });
        port
    }

    /// A TCP server that runs `respond` on each connection.
    async fn tcp_server<F, Fut>(respond: F) -> u16
    where
        F: Fn(TcpStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(respond(socket));
            }
        });
        port
    }

    /// russh builds most algorithms only on request (Cargo features), and a
    /// home server that shares none with gitaway would always look like
    /// "away". Servers set up to allow a single one must still verify.
    #[test]
    fn servers_limited_to_one_common_algorithm_are_recognised() {
        use russh::{cipher, kex};
        let only_kex = |name| Preferred {
            kex: Cow::Owned(vec![name]),
            ..Preferred::DEFAULT
        };
        let only_cipher = |name| Preferred {
            cipher: Cow::Owned(vec![name]),
            ..Preferred::DEFAULT
        };
        let servers = [
            ("mlkem768x25519", only_kex(kex::MLKEM768X25519_SHA256)),
            ("curve25519", only_kex(kex::CURVE25519)),
            ("dh group 14", only_kex(kex::DH_G14_SHA256)),
            ("chacha20-poly1305", only_cipher(cipher::CHACHA20_POLY1305)),
            ("aes256-gcm", only_cipher(cipher::AES_256_GCM)),
            ("aes256-ctr", only_cipher(cipher::AES_256_CTR)),
            ("aes128-ctr", only_cipher(cipher::AES_128_CTR)),
        ];
        let timeouts = Timeouts {
            connect: Duration::from_millis(500),
            exchange: Duration::from_secs(5),
        };
        runtime().block_on(async {
            for (name, preferred) in servers {
                let key = ed25519(1);
                let port = ssh_server_offering(vec![key.clone()], preferred).await;
                let verdict = verify(&home(port, &key), timeouts).await;
                assert_eq!(verdict, Verdict::Home, "{name}");
            }
        });
    }

    #[test]
    fn a_home_with_no_pinned_key_is_away() {
        runtime().block_on(async {
            let key = ed25519(1);
            let port = ssh_server(vec![key.clone()]).await;
            let mut unpinned = home(port, &key);
            unpinned.host_key = None;
            assert_eq!(
                verify(&unpinned, fast()).await,
                Verdict::Away(AwayReason::NotPinned)
            );
        });
    }

    #[test]
    fn capture_returns_the_key_the_server_proved() {
        runtime().block_on(async {
            let key = ed25519(3);
            let port = ssh_server(vec![key.clone()]).await;
            let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let captured = capture(stream, Duration::from_secs(2), None).await.unwrap();
            assert!(captured.matches(key.public_key()));
        });
    }

    #[test]
    fn capture_fails_clearly_when_no_ssh_server_answers() {
        runtime().block_on(async {
            let not_ssh = tcp_server(|mut socket| async move {
                let _ = socket.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            })
            .await;
            let stream = TcpStream::connect(("127.0.0.1", not_ssh)).await.unwrap();
            let error = capture(stream, Duration::from_secs(2), None)
                .await
                .unwrap_err();
            assert!(matches!(error, CaptureError::Handshake(_)), "{error}");

            let silent = tcp_server(|socket| async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                drop(socket);
            })
            .await;
            let stream = TcpStream::connect(("127.0.0.1", silent)).await.unwrap();
            let error = capture(stream, Duration::from_millis(300), None)
                .await
                .unwrap_err();
            assert!(matches!(error, CaptureError::Timeout(_)), "{error}");
        });
    }

    /// RFC 4253 section 4.2: no whitespace or minus sign in the software
    /// version, which a pre-release version would otherwise bring in.
    #[test]
    fn the_identification_string_is_valid_ssh() {
        runtime().block_on(async {
            let (client, server) = tokio::io::duplex(4096);
            let reader = async {
                let mut line = String::new();
                BufReader::new(server).read_line(&mut line).await.unwrap();
                line
            };
            let (_, line) = tokio::join!(capture(client, Duration::from_secs(2), None), reader);
            let software = line
                .strip_prefix("SSH-2.0-")
                .and_then(|rest| rest.strip_suffix("\r\n"))
                .unwrap_or_else(|| panic!("{line:?}"));
            assert!(software.starts_with("gitaway_"), "{line:?}");
            assert!(
                software.chars().all(|c| c.is_ascii_graphic() && c != '-'),
                "{line:?}"
            );
        });
    }

    #[test]
    fn capture_offers_every_pinnable_type_with_the_preferred_one_first() {
        let rsa = Algorithm::Rsa { hash: None };
        let default = capture_algorithms(None);
        assert_eq!(default[0], Algorithm::Ed25519);
        let preferred = capture_algorithms(Some(rsa.clone()));
        assert_eq!(&preferred[..2], &signature_algorithms(rsa.clone())[..]);
        for offered in [&default, &preferred] {
            assert!(!offered.contains(&rsa), "SHA-1 RSA is never offered");
            assert_eq!(offered.len(), 6, "{offered:?}");
            assert!(offered.contains(&Algorithm::Ed25519));
        }
    }

    #[test]
    fn the_pinned_server_is_home() {
        runtime().block_on(async {
            let key = ed25519(1);
            let port = ssh_server(vec![key.clone()]).await;
            assert_eq!(verify(&home(port, &key), fast()).await, Verdict::Home);
        });
    }

    #[test]
    fn a_server_with_another_key_is_away_and_named() {
        runtime().block_on(async {
            let (real, pinned) = (ed25519(1), ed25519(2));
            let port = ssh_server(vec![real.clone()]).await;
            let expected = real.public_key().fingerprint(HashAlg::Sha256).to_string();
            assert_eq!(
                verify(&home(port, &pinned), fast()).await,
                Verdict::Away(AwayReason::WrongKey {
                    fingerprint: expected
                })
            );
        });
    }

    /// Only "away" is asserted, not which failure: a freed port can be handed
    /// straight to a server in a parallel test, so the connection may be
    /// refused or accepted and reset. Neither may ever count as home.
    #[test]
    fn a_port_with_nothing_listening_is_away() {
        runtime().block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            let verdict = verify(&home(port, &ed25519(1)), fast()).await;
            assert!(matches!(verdict, Verdict::Away(_)), "{verdict:?}");
        });
    }

    #[test]
    fn a_silent_server_times_out_as_away() {
        runtime().block_on(async {
            let port = tcp_server(|socket| async move {
                // Hold the connection open without ever speaking.
                let _socket = socket;
                std::future::pending::<()>().await;
            })
            .await;
            let timeouts = Timeouts {
                connect: Duration::from_millis(500),
                exchange: Duration::from_millis(100),
            };
            assert_eq!(
                verify(&home(port, &ed25519(1)), timeouts).await,
                Verdict::Away(AwayReason::ExchangeTimeout(timeouts.exchange))
            );
        });
    }

    /// OpenSSH refuses a blocked address with a line of text instead of its
    /// SSH version. Any other server that hangs up looks the same.
    #[test]
    fn a_server_that_hangs_up_is_away_and_told_apart_from_a_failed_exchange() {
        runtime().block_on(async {
            let port = tcp_server(|mut socket| async move {
                let _ = socket.write_all(b"Not allowed at this time\r\n").await;
            })
            .await;
            assert_eq!(
                verify(&home(port, &ed25519(1)), fast()).await,
                Verdict::Away(AwayReason::Dropped)
            );

            let no_common_cipher = Preferred {
                cipher: Cow::Owned(vec![russh::cipher::NONE]),
                ..Preferred::DEFAULT
            };
            let port = ssh_server_offering(vec![ed25519(1)], no_common_cipher).await;
            let verdict = verify(&home(port, &ed25519(1)), fast()).await;
            assert!(
                matches!(verdict, Verdict::Away(AwayReason::Handshake(_))),
                "{verdict:?}"
            );
        });
    }

    #[test]
    fn an_unroutable_address_is_away_within_the_timeout() {
        let mut target = home(9, &ed25519(1));
        // A documentation address: nothing answers, whether or not a route exists.
        target.ssh.host = "192.0.2.1".into();
        let started = Instant::now();
        let verdict = check_with(&target, Timeouts::default()).unwrap();
        assert!(matches!(verdict, Verdict::Away(_)), "{verdict:?}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    /// The blocking wrapper works from ordinary code, with the server on
    /// another thread.
    #[test]
    fn check_with_blocks_until_done() {
        let key = ed25519(3);
        let (port_tx, port_rx) = std::sync::mpsc::channel();
        let server_key = key.clone();
        std::thread::spawn(move || {
            runtime().block_on(async move {
                port_tx.send(ssh_server(vec![server_key]).await).unwrap();
                std::future::pending::<()>().await;
            });
        });
        let port = port_rx.recv().unwrap();
        assert_eq!(
            check_with(&home(port, &key), fast()).unwrap(),
            Verdict::Home
        );
    }

    #[test]
    fn rsa_pins_offer_only_sha2_signatures() {
        let offered = signature_algorithms(Algorithm::Rsa { hash: None });
        assert!(!offered.contains(&Algorithm::Rsa { hash: None }));
        assert!(offered.contains(&Algorithm::Rsa {
            hash: Some(HashAlg::Sha512)
        }));
        assert_eq!(
            signature_algorithms(Algorithm::Ed25519),
            [Algorithm::Ed25519]
        );
    }
}

/// Tests that need OpenSSH's `ssh-keygen`, to prove interoperability with the
/// keys and fingerprints users will actually paste.
#[cfg(all(test, unix))]
mod openssh_tests {
    use super::*;
    use crate::address::HostPort;
    use std::process::Command;
    use tokio::net::TcpListener;

    /// Generates a key with ssh-keygen. Returns (private key, public key line).
    ///
    /// russh can't load about 1 in 256 of ssh-keygen's ECDSA private keys
    /// (those whose private value starts with a zero byte), so a key it
    /// can't load is made again. Only the test server needs the private key;
    /// gitaway itself reads public keys only.
    fn keygen(dir: &std::path::Path, kind: &str) -> (russh::keys::PrivateKey, String) {
        let path = dir.join(kind);
        let mut tries = 0;
        loop {
            tries += 1;
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(path.with_extension("pub"));
            let status = Command::new("ssh-keygen")
                .args(["-q", "-t", kind, "-N", "", "-C", "test", "-f"])
                .arg(&path)
                .status()
                .expect("ssh-keygen is needed for these tests");
            assert!(status.success());
            match russh::keys::load_secret_key(&path, None) {
                Ok(private) => {
                    let public = std::fs::read_to_string(path.with_extension("pub")).unwrap();
                    return (private, public);
                }
                Err(e) if tries < 5 => eprintln!("generating {kind} again: {e}"),
                Err(e) => panic!("russh can't load ssh-keygen's {kind} keys: {e}"),
            }
        }
    }

    fn fingerprint_from_ssh_keygen(public_key_file: &std::path::Path) -> String {
        let out = Command::new("ssh-keygen")
            .arg("-lf")
            .arg(public_key_file)
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        text.split_whitespace().nth(1).unwrap().to_owned()
    }

    #[test]
    fn fingerprints_match_ssh_keygen() {
        let dir = tempfile::TempDir::new().unwrap();
        for kind in ["ed25519", "ecdsa", "rsa"] {
            let (_, public) = keygen(dir.path(), kind);
            let key: HostKey = public.parse().unwrap();
            assert_eq!(
                key.fingerprint(),
                fingerprint_from_ssh_keygen(&dir.path().join(format!("{kind}.pub"))),
                "{kind}"
            );
        }
    }

    /// An SSH server on 127.0.0.1 with all of `keys`. Returns its port.
    async fn multi_key_server(keys: &[(russh::keys::PrivateKey, String)]) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut config = russh::server::Config::default();
        config.keys = keys.iter().map(|(private, _)| private.clone()).collect();
        let config = Arc::new(config);
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let config = Arc::clone(&config);
                tokio::spawn(async move {
                    if let Ok(session) =
                        russh::server::run_stream(config, socket, super::tests_support::Server)
                            .await
                    {
                        let _ = session.await;
                    }
                });
            }
        });
        port
    }

    /// Capturing from a server with several host keys gets Ed25519, the best
    /// type, unless a pinned key's type is preferred: then that one, so it
    /// can be compared with the pin.
    #[test]
    fn capture_takes_ed25519_or_the_preferred_type_from_multi_key_servers() {
        let dir = tempfile::TempDir::new().unwrap();
        // Ed25519 last, so the server's own order can't be what picks it.
        let keys: Vec<_> = ["rsa", "ecdsa", "ed25519"]
            .into_iter()
            .map(|kind| keygen(dir.path(), kind))
            .collect();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let port = multi_key_server(&keys).await;
            let capture_preferring = |prefer: Option<Algorithm>| async move {
                let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .unwrap();
                capture(stream, Duration::from_secs(5), prefer)
                    .await
                    .unwrap()
            };
            let ed25519: HostKey = keys[2].1.parse().unwrap();
            assert!(capture_preferring(None).await.same_key(&ed25519));
            for (_, public) in &keys {
                let pinned: HostKey = public.parse().unwrap();
                let captured = capture_preferring(Some(pinned.algorithm())).await;
                assert!(captured.same_key(&pinned), "{public}");
            }
        });
    }

    /// A server with several host keys presents the one the client asks for
    /// first. Pinning each key in turn must still verify, which only works
    /// because the client offers just the pinned key's type.
    #[test]
    fn the_pinned_key_type_is_requested_from_multi_key_servers() {
        let dir = tempfile::TempDir::new().unwrap();
        let keys: Vec<_> = ["ed25519", "ecdsa", "rsa"]
            .into_iter()
            .map(|kind| keygen(dir.path(), kind))
            .collect();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let port = multi_key_server(&keys).await;
            for (_, public) in &keys {
                let home = Home {
                    ssh: HostPort {
                        host: "127.0.0.1".into(),
                        port: Some(port),
                    },
                    host_key: Some(public.parse().unwrap()),
                };
                let timeouts = Timeouts {
                    connect: Duration::from_millis(500),
                    exchange: Duration::from_secs(2),
                };
                assert_eq!(verify(&home, timeouts).await, Verdict::Home, "{public}");
            }
        });
    }
}

#[cfg(test)]
mod tests_support {
    /// A russh server handler with every default: enough for a key exchange.
    pub struct Server;
    impl russh::server::Handler for Server {
        type Error = russh::Error;
    }
}
