// Keykeeper: the TLS of the connections the server makes (the HTTP client,
// SMTP, and syslog to event destinations), against stand-ins in this test on
// 127.0.0.1 that each take only one key agreement group. With the provider
// main() installs (`install_rustls_crypto_provider`), each client agrees on
// X25519MLKEM768 with a stand-in that takes only that, and still connects to
// one that takes only X25519, as a server without post-quantum key agreement
// does. The group is what the stand-in's handshake settled on, asserted, not
// assumed. See DESIGN.md in the meta repo, "Quantum-safe encryption", "TLS".

use std::{sync::Arc, time::Duration};

use lettre::{
    AsyncSmtpTransport, Tokio1Executor,
    transport::smtp::client::{Certificate as SmtpCertificate, Tls, TlsParameters},
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::{
        X509Builder, X509NameBuilder,
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName},
    },
};
use rustls::{
    NamedGroup,
    crypto::{
        CryptoProvider, SupportedKxGroup,
        aws_lc_rs::{self, kx_group},
    },
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

/// What a stand-in speaks once its handshake is done.
#[derive(Clone, Copy, Debug)]
enum Speaks {
    /// Answers one request with 200.
    Http,
    /// A mail server's side of a connection test: a greeting, then 250 to
    /// everything but QUIT, which gets 221.
    Smtp,
    /// Reads what's sent until the client closes.
    Syslog,
}

/// What a stand-in saw of its one connection.
#[derive(Debug)]
struct Seen {
    /// The group the handshake settled on.
    agreed: Option<NamedGroup>,
    /// What went wrong, if anything did.
    trouble: Option<String>,
}

/// A stand-in on 127.0.0.1 for one connection, taking only `group`.
struct Standin {
    port: u16,
    /// Its certificate, which the client is told to trust.
    pem: String,
    seen: JoinHandle<Seen>,
}

/// A throwaway certificate for 127.0.0.1: a server's, not a CA's, trusted
/// as it is. Its PEM, its DER, and its key's PKCS#8.
fn certificate() -> (String, Vec<u8>, Vec<u8>) {
    let key =
        PKey::from_ec_key(EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "127.0.0.1").unwrap();
    let name = name.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(&BigNum::from_u32(11).unwrap().to_asn1_integer().unwrap()).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    b.set_not_after(&Asn1Time::days_from_now(2).unwrap()).unwrap();
    b.append_extension(BasicConstraints::new().critical().build().unwrap()).unwrap();
    b.append_extension(KeyUsage::new().critical().digital_signature().build().unwrap()).unwrap();
    b.append_extension(ExtendedKeyUsage::new().server_auth().build().unwrap()).unwrap();
    let san = SubjectAlternativeName::new().ip("127.0.0.1").build(&b.x509v3_context(None, None)).unwrap();
    b.append_extension(san).unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = b.build();
    (String::from_utf8(cert.to_pem().unwrap()).unwrap(), cert.to_der().unwrap(), key.private_key_to_pkcs8().unwrap())
}

impl Standin {
    async fn start(group: &'static dyn SupportedKxGroup, speaks: Speaks) -> Self {
        // The clients' provider, as main() installs it before anything else.
        crate::install_rustls_crypto_provider();
        let (pem, cert, key) = certificate();
        let only = CryptoProvider {
            kx_groups: vec![group],
            ..aws_lc_rs::default_provider()
        };
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(only))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert)], PrivateKeyDer::Pkcs8(key.into()))
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = tokio::spawn(async move {
            let tcp = match tokio::time::timeout(Duration::from_secs(30), listener.accept()).await {
                Ok(Ok((tcp, _))) => tcp,
                Ok(Err(e)) => return Seen::failed(format!("no connection: {e}")),
                Err(_) => return Seen::failed("no connection in 30 seconds".to_owned()),
            };
            let mut tls = match tokio::time::timeout(Duration::from_secs(20), acceptor.accept(tcp)).await {
                Ok(Ok(tls)) => tls,
                // No group in common, for one.
                Ok(Err(e)) => return Seen::failed(format!("the handshake: {e}")),
                Err(_) => return Seen::failed("the handshake timed out".to_owned()),
            };
            let agreed = tls.get_ref().1.negotiated_key_exchange_group().map(|g| g.name());
            let spoke = tokio::time::timeout(Duration::from_secs(20), speak(&mut tls, speaks)).await;
            let trouble = match spoke {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(format!("{speaks:?}: {e}")),
                Err(_) => Some(format!("{speaks:?}: timed out")),
            };
            Seen {
                agreed,
                trouble,
            }
        });
        Self {
            port,
            pem,
            seen,
        }
    }

    async fn seen(self) -> Seen {
        self.seen.await.expect("the stand-in")
    }
}

impl Seen {
    fn failed(why: String) -> Self {
        Self {
            agreed: None,
            trouble: Some(why),
        }
    }
}

async fn speak<S: AsyncRead + AsyncWrite + Unpin>(tls: &mut S, speaks: Speaks) -> std::io::Result<()> {
    match speaks {
        Speaks::Http => {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if tls.read(&mut byte).await? == 0 {
                    return Err(std::io::ErrorKind::UnexpectedEof.into());
                }
                head.push(byte[0]);
            }
            tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").await?;
            tls.shutdown().await
        }
        Speaks::Smtp => {
            let (reader, mut writer) = tokio::io::split(tls);
            writer.write_all(b"220 standin.test ESMTP\r\n").await?;
            let mut lines = BufReader::new(reader).lines();
            while let Some(line) = lines.next_line().await? {
                let command = line.to_ascii_uppercase();
                if command.starts_with("QUIT") {
                    writer.write_all(b"221 Bye\r\n").await?;
                    break;
                }
                let answer: &[u8] = if command.starts_with("EHLO") || command.starts_with("HELO") {
                    b"250 standin.test\r\n"
                } else {
                    b"250 OK\r\n"
                };
                writer.write_all(answer).await?;
            }
            writer.shutdown().await
        }
        Speaks::Syslog => {
            let mut sent = Vec::new();
            tls.read_to_end(&mut sent).await?;
            if sent.is_empty() {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            Ok(())
        }
    }
}

/// The server's HTTP client (icons, Entra, Duo, Stripe, push, webhooks, and
/// the rest all use reqwest with this provider), trusting the stand-in.
async fn http(standin: &Standin) -> Result<u16, String> {
    let client = crate::http_client::get_reqwest_client_builder(false)
        .no_proxy()
        .add_root_certificate(reqwest::Certificate::from_pem(standin.pem.as_bytes()).unwrap())
        .build()
        .map_err(|e| format!("{e:?}"))?;
    let response =
        client.get(format!("https://127.0.0.1:{}/", standin.port)).send().await.map_err(|e| format!("{e:?}"))?;
    let status = response.status().as_u16();
    response.bytes().await.map_err(|e| format!("{e:?}"))?;
    Ok(status)
}

/// SMTP as mail.rs makes it with SMTP_SECURITY=force_tls (lettre, TLS from
/// the first byte), trusting the stand-in: whether the connection test passed.
async fn smtp(standin: &Standin) -> Result<bool, String> {
    let tls = TlsParameters::builder("127.0.0.1".to_owned())
        .add_root_certificate(SmtpCertificate::from_pem(standin.pem.as_bytes()).unwrap())
        .build()
        .map_err(|e| format!("{e:?}"))?;
    let transport: AsyncSmtpTransport<Tokio1Executor> =
        AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous("127.0.0.1")
            .port(standin.port)
            .timeout(Some(Duration::from_secs(10)))
            .tls(Tls::Wrapper(tls))
            .build();
    transport.test_connection().await.map_err(|e| format!("{e:?}"))
}

/// Syslog over TLS as event streaming sends it (`syslog_tls` with the
/// destination's own certificate authority, then tokio-rustls), to the
/// stand-in: one message, then closed.
async fn syslog(standin: &Standin) -> Result<(), String> {
    let config = crate::keykeeper_streaming::syslog_tls(Some(standin.pem.as_str()))?;
    let tcp = TcpStream::connect(("127.0.0.1", standin.port)).await.map_err(|e| e.to_string())?;
    let name = ServerName::try_from("127.0.0.1".to_owned()).map_err(|e| e.to_string())?;
    let mut tls =
        tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, tcp).await.map_err(|e| e.to_string())?;
    tls.write_all(b"50 <110>1 2026-12-15T00:00:00Z standin passbundle - - - test").await.map_err(|e| e.to_string())?;
    tls.shutdown().await.map_err(|e| e.to_string())
}

#[test]
fn the_provider_main_installs_offers_x25519mlkem768_first() {
    crate::install_rustls_crypto_provider();
    let provider = CryptoProvider::get_default().expect("a provider is installed");
    let groups: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768), "{groups:?}");
    assert!(groups.contains(&NamedGroup::X25519), "{groups:?}");
    // Syslog with the system's certificate authorities takes the same one.
    let system = crate::keykeeper_streaming::syslog_tls(None).unwrap();
    let groups: Vec<NamedGroup> = system.crypto_provider().kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768), "{groups:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_http_client_agrees_on_x25519mlkem768_and_still_connects_where_only_x25519_is_taken() {
    let hybrid = Standin::start(kx_group::X25519MLKEM768, Speaks::Http).await;
    let got = http(&hybrid).await;
    let seen = hybrid.seen().await;
    assert_eq!(seen.agreed, Some(NamedGroup::X25519MLKEM768), "{seen:?} {got:?}");
    assert_eq!(seen.trouble, None);
    assert_eq!(got, Ok(200));

    let classical = Standin::start(kx_group::X25519, Speaks::Http).await;
    let got = http(&classical).await;
    let seen = classical.seen().await;
    assert_eq!(seen.agreed, Some(NamedGroup::X25519), "{seen:?} {got:?}");
    assert_eq!(seen.trouble, None);
    assert_eq!(got, Ok(200));
}

#[tokio::test(flavor = "multi_thread")]
async fn smtp_agrees_on_x25519mlkem768_and_still_connects_where_only_x25519_is_taken() {
    let hybrid = Standin::start(kx_group::X25519MLKEM768, Speaks::Smtp).await;
    let got = smtp(&hybrid).await;
    let seen = hybrid.seen().await;
    assert_eq!(seen.agreed, Some(NamedGroup::X25519MLKEM768), "{seen:?} {got:?}");
    assert_eq!(seen.trouble, None);
    assert_eq!(got, Ok(true));

    let classical = Standin::start(kx_group::X25519, Speaks::Smtp).await;
    let got = smtp(&classical).await;
    let seen = classical.seen().await;
    assert_eq!(seen.agreed, Some(NamedGroup::X25519), "{seen:?} {got:?}");
    assert_eq!(seen.trouble, None);
    assert_eq!(got, Ok(true));
}

#[tokio::test(flavor = "multi_thread")]
async fn syslog_agrees_on_x25519mlkem768_and_still_connects_where_only_x25519_is_taken() {
    let hybrid = Standin::start(kx_group::X25519MLKEM768, Speaks::Syslog).await;
    let got = syslog(&hybrid).await;
    let seen = hybrid.seen().await;
    assert_eq!(seen.agreed, Some(NamedGroup::X25519MLKEM768), "{seen:?} {got:?}");
    assert_eq!(seen.trouble, None);
    assert_eq!(got, Ok(()));

    let classical = Standin::start(kx_group::X25519, Speaks::Syslog).await;
    let got = syslog(&classical).await;
    let seen = classical.seen().await;
    assert_eq!(seen.agreed, Some(NamedGroup::X25519), "{seen:?} {got:?}");
    assert_eq!(seen.trouble, None);
    assert_eq!(got, Ok(()));
}
