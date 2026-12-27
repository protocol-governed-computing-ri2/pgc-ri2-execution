//! The link between members on different nodes (`2g` §7).
//!
//! **Each member holds a key pair of its own,** in its node's data folder, `platform/links/<member>.key`.
//! The public half, `<member>.pub`, sits beside it, and in the same folder of each node that runs
//! another member. A first start makes the keys a node's own members lack. The operator then copies each `.pub` file to
//! the other nodes.
//!
//! **Every connection is TLS 1.3, and both ends prove who they are** with those keys (RFC 7250). The caller names the member
//! it wants, and accepts only that member's key. The receiver accepts only a key it holds. So a
//! message is encrypted, comes from the member it claims, and reaches the member it names, wherever the two run. A stranger never
//! gets past the handshake.
//!
//! The link carries HTTP: `/federation/inbox` takes one outbox item, and `/federation/ask` one interactive request.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pgc_ri2_snapshot_format::{canonical, from_canonical, signature, Map, Value};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::AlwaysResolvesClientRawPublicKeys;
use rustls::crypto::{ring, verify_tls13_signature_with_raw_key, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, DistinguishedName, Error, ServerConfig, ServerConnection, SignatureScheme, StreamOwned};

use crate::deployment::Deployment;
use crate::{promises, Asker, Snapshot};

/// How long a peer that did not answer rests before the node tries it again.
const REST: Duration = Duration::from_secs(2);
/// How long one connection attempt, and one handshake, may take.
const REACH: Duration = Duration::from_secs(2);

/// An Ed25519 public key as TLS carries it: a fixed header, then the 32 bytes of the key (RFC 8410).
fn spki(public: &[u8; 32]) -> Vec<u8> {
    [&[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00], &public[..]].concat()
}

/// A key pair in the form TLS signs with (RFC 8410).
fn certified(seed: &[u8; 32], public: &[u8; 32]) -> Result<Arc<CertifiedKey>, String> {
    let der = [&[0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20], &seed[..]].concat();
    let key = ring::sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(der)).map_err(|e| format!("the member key: {e}"))?;
    Ok(Arc::new(CertifiedKey::new(vec![CertificateDer::from(spki(public))], key)))
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

/// Accepts exactly the keys it holds, on either end of a connection.
#[derive(Debug)]
struct Known(Vec<Vec<u8>>);

impl Known {
    fn holds(&self, key: &CertificateDer) -> Result<(), Error> {
        if self.0.iter().any(|k| k.as_slice() == key.as_ref()) { Ok(()) } else { Err(Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)) }
    }

    fn signed(message: &[u8], key: &CertificateDer, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature_with_raw_key(message, &SubjectPublicKeyInfoDer::from(key.as_ref()), dss, &provider().signature_verification_algorithms)
    }
}

impl ServerCertVerifier for Known {
    fn verify_server_cert(&self, key: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, Error> {
        self.holds(key).map(|_| ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("the link takes TLS 1.3 alone".into()))
    }
    fn verify_tls13_signature(&self, message: &[u8], key: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Known::signed(message, key, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for Known {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(&self, key: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: UnixTime) -> Result<ClientCertVerified, Error> {
        self.holds(key).map(|_| ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("the link takes TLS 1.3 alone".into()))
    }
    fn verify_tls13_signature(&self, message: &[u8], key: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Known::signed(message, key, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Answers a connection with the key of the member it names, and answers no other name.
#[derive(Debug)]
struct Own(BTreeMap<String, Arc<CertifiedKey>>);

impl ResolvesServerCert for Own {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.get(hello.server_name()?).cloned()
    }
    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

/// Where a node keeps the link keys.
pub fn folder(data: &Path) -> PathBuf {
    data.join("platform").join("links")
}

/// Send one post to `to` at `at`, as the holder of `key`, over TLS that accepts only `to`'s public key.
/// Gives the answer's status and body.
pub fn send(at: SocketAddr, to: &str, public: &[u8; 32], key: Arc<CertifiedKey>, path: &str, body: &[u8], wait: Duration) -> Result<(u16, String), String> {
    let config = ClientConfig::builder_with_provider(provider()).with_protocol_versions(&[&rustls::version::TLS13]).map_err(|e| e.to_string())?
        .dangerous().with_custom_certificate_verifier(Arc::new(Known(vec![spki(public)])))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(key)));
    let name = ServerName::try_from(to.to_string()).map_err(|_| format!("{to} is no member's name"))?;
    let conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let tcp = TcpStream::connect_timeout(&at, REACH).map_err(|e| format!("{to} at {at}: {e}"))?;
    tcp.set_read_timeout(Some(wait)).and_then(|_| tcp.set_write_timeout(Some(REACH))).map_err(|e| e.to_string())?;
    let mut stream = StreamOwned::new(conn, tcp);
    // a peer that refuses this member's key says so in an alert, and either side may see the refusal first
    let failed = |e: std::io::Error| match e.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
        Some(Error::AlertReceived(alert)) => format!("{to} refused the key: {alert:?}"),
        Some(Error::InvalidCertificate(_)) => format!("the server at {at} holds another key than {to}'s"),
        _ => format!("{to} at {at} gave no answer: {e}"),
    };
    let head = format!("POST {path} HTTP/1.1\r\nHost: {to}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    stream.write_all(head.as_bytes()).and_then(|_| stream.write_all(body)).and_then(|_| stream.flush()).map_err(failed)?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).map_err(failed)?;
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| format!("{to} gave no HTTP answer"))?;
    let status = String::from_utf8_lossy(&answer[..end]).split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    Ok((status, String::from_utf8_lossy(&answer[end + 4..]).to_string()))
}

/// The key pair in `file`, made there with its public half beside it when it is missing.
pub fn key_in(file: &Path) -> Result<Arc<CertifiedKey>, String> {
    let (seed, public) = signature::key_pair(file)?;
    certified(&seed, &public)
}

/// This node's end of the link: its own members' keys, and where each other member runs.
pub struct Link {
    decl: Value,
    keys: BTreeMap<String, Arc<CertifiedKey>>,
    peers: BTreeMap<String, (SocketAddr, [u8; 32])>,
    server: Arc<ServerConfig>,
    /// Each outbox item a peer has taken, as `<recipient> <event_id>`, so the node offers it once.
    pub taken: RefCell<BTreeSet<String>>,
    resting: RefCell<HashMap<String, Instant>>,
}

impl Link {
    /// Open the link of the deployment's node, or none when no other node runs a member. A member
    /// whose key is missing gets one. A peer whose public key is missing stops the start.
    pub fn open(dep: &Deployment, snaps: &[Snapshot]) -> Result<Option<Link>, String> {
        if dep.here.link.is_none() || snaps.is_empty() {
            return Ok(None);
        }
        let at = folder(&dep.here.data);
        let mut keys = BTreeMap::new();
        for m in &dep.here.members {
            keys.insert(m.clone(), key_in(&at.join(format!("{m}.key")))?);
        }
        let (mut peers, mut missing) = (BTreeMap::new(), Vec::new());
        for n in &dep.others {
            for (m, address) in n.members.iter().filter_map(|m| Some((m, n.link?))) {
                let file = at.join(format!("{m}.pub"));
                if file.is_file() {
                    peers.insert(m.clone(), (address, signature::public_bytes(&file)?));
                } else {
                    missing.push(format!("{m}.pub from node {}", n.name));
                }
            }
        }
        if !missing.is_empty() {
            return Err(promises::no_key(&snaps[0], &format!("{} lacks the public key of a member on another node. Start each node once, and copy into it: {}", at.display(), missing.join(", "))));
        }
        let known = Known(peers.values().map(|(_, k)| spki(k)).collect());
        let server = ServerConfig::builder_with_provider(provider()).with_protocol_versions(&[&rustls::version::TLS13]).map_err(|e| e.to_string())?
            .with_client_cert_verifier(Arc::new(known)).with_cert_resolver(Arc::new(Own(keys.clone())));
        Ok(Some(Link { decl: dep.decl.clone(), keys, peers, server: Arc::new(server), taken: RefCell::default(), resting: RefCell::default() }))
    }

    /// Take a connection: the member that opened it, the member it asks for, and the stream between
    /// them. A caller whose key this node does not hold gets no further than the handshake.
    pub fn take(&self, mut tcp: TcpStream) -> Result<(String, String, StreamOwned<ServerConnection, TcpStream>), String> {
        tcp.set_read_timeout(Some(REACH)).and_then(|_| tcp.set_write_timeout(Some(REACH))).map_err(|e| e.to_string())?;
        let mut conn = ServerConnection::new(self.server.clone()).map_err(|e| e.to_string())?;
        while conn.is_handshaking() {
            if let Err(e) = conn.complete_io(&mut tcp) {
                // tell the caller why, as far as the connection still allows
                let _ = conn.write_tls(&mut tcp);
                return Err(e.to_string());
            }
        }
        let key = conn.peer_certificates().and_then(|c| c.first()).ok_or("the caller showed no key")?;
        let from = self.peers.iter().find(|(_, (_, k))| spki(k) == key.as_ref()).map(|(m, _)| m.clone()).ok_or("the caller's key is no member's")?;
        let me = conn.server_name().ok_or("the caller named no member")?.to_string();
        Ok((from, me, StreamOwned::new(conn, tcp)))
    }

    /// Post `body` from this node's member `me` to the member `to` on another node. A peer that gave no
    /// answer rests for a moment, so it holds up nobody else.
    pub fn post(&self, me: &str, to: &str, path: &str, body: &[u8], wait: Duration) -> Result<(u16, String), String> {
        let (at, public) = self.peers.get(to).ok_or_else(|| format!("{to} runs on no other node"))?;
        let key = self.keys.get(me).ok_or_else(|| format!("{me} does not run on this node"))?;
        if self.resting.borrow().get(to).is_some_and(|since| since.elapsed() < REST) {
            return Err(format!("{to} rests"));
        }
        let got = send(*at, to, public, key.clone(), path, body, wait);
        match &got {
            Ok(_) => self.resting.borrow_mut().remove(to),
            Err(_) => self.resting.borrow_mut().insert(to.to_string(), Instant::now()),
        };
        got
    }

    /// True when another node runs the member.
    pub fn reaches(&self, member: &str) -> bool {
        self.peers.contains_key(member)
    }

    /// Whether the manifest permits `caller` the request `contract`.
    pub fn permits(&self, caller: &str, contract: &str) -> bool {
        self.decl.at(&["requests"]).map(Value::list).unwrap_or(&[]).iter()
            .any(|p| p.str_at(&["caller"]) == Some(caller) && p.str_at(&["contract"]) == Some(contract))
    }

    /// The asker of a node: an ask of a member on another node crosses the link, when the manifest
    /// permits it, and `local` answers every other.
    pub fn asker(link: &Rc<Link>, local: Asker) -> Asker {
        let link = link.clone();
        Rc::new(move |caller: &str, contract: &str, takes: &Map| {
            let provider = contract.split("::").next().unwrap_or("");
            if !link.reaches(provider) {
                return local(caller, contract, takes);
            }
            if !link.permits(caller, contract) {
                return None;
            }
            let body = canonical(&Value::Map(Map(vec![("contract".into(), Value::Str(contract.into())), ("takes".into(), Value::Map(takes.clone()))]))).ok()?;
            let (status, answer) = link.post(caller, provider, "/federation/ask", &body, Duration::from_secs(30)).ok()?;
            let v = from_canonical(answer.as_bytes()).ok().filter(|_| status == 200)?;
            Some((v.str_at(&["outcome"])?.to_string(), v.get("gives").and_then(Value::as_map).cloned().unwrap_or_default()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// One node that runs `b` and knows `a`, answering one connection with who it took it for.
    fn answering(at: &Path) -> (SocketAddr, std::thread::JoinHandle<Result<(String, String), String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (a, _) = (signature::public_bytes(&at.join("a.pub")).unwrap(), ());
        let own = key_in(&at.join("b.key")).unwrap();
        let handle = std::thread::spawn(move || {
            let keys = BTreeMap::from([("b".to_string(), own)]);
            let server = ServerConfig::builder_with_provider(provider()).with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
                .with_client_cert_verifier(Arc::new(Known(vec![spki(&a)]))).with_cert_resolver(Arc::new(Own(keys.clone())));
            let link = Link { decl: Value::Map(Map::default()), keys, peers: BTreeMap::from([("a".to_string(), (address, a))]), server: Arc::new(server), taken: RefCell::default(), resting: RefCell::default() };
            let (from, me, mut stream) = link.take(listener.accept().unwrap().0)?;
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).map_err(|e| e.to_string())?;
            assert!(buf[..n].starts_with(b"POST /x"));
            stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nheard").unwrap();
            stream.conn.send_close_notify();
            stream.flush().unwrap();
            Ok((from, me))
        });
        (address, handle)
    }

    #[test]
    fn the_link_admits_only_a_member_whose_key_it_holds() {
        let at = std::env::temp_dir().join(format!("pgc-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at);
        let (a, stranger) = (key_in(&at.join("a.key")).unwrap(), key_in(&at.join("c.key")).unwrap());
        key_in(&at.join("b.key")).unwrap();
        let (b, other) = (signature::public_bytes(&at.join("b.pub")).unwrap(), signature::public_bytes(&at.join("c.pub")).unwrap());
        let wait = Duration::from_secs(5);

        let (to, node) = answering(&at);
        assert_eq!(send(to, "b", &b, a.clone(), "/x", b"{}", wait).unwrap(), (200, "heard".to_string()));
        assert_eq!(node.join().unwrap().unwrap(), ("a".to_string(), "b".to_string()), "each end knows the other");

        let (to, node) = answering(&at);
        assert!(send(to, "b", &b, stranger, "/x", b"{}", wait).unwrap_err().contains("refused the key"));
        assert!(node.join().unwrap().is_err(), "a stranger's post is never read");

        let (to, node) = answering(&at);
        assert!(send(to, "b", &other, a.clone(), "/x", b"{}", wait).unwrap_err().contains("holds another key"));
        assert!(node.join().unwrap().is_err(), "a caller that expects another server says nothing");

        let (to, node) = answering(&at);
        assert!(send(to, "d", &b, a, "/x", b"{}", wait).is_err(), "a member the node does not run answers nobody");
        assert!(node.join().unwrap().is_err());

        let (to, node) = answering(&at);
        TcpStream::connect(to).unwrap().write_all(b"POST /federation/inbox HTTP/1.1\r\n\r\n").unwrap();
        assert!(node.join().unwrap().is_err(), "a post with no encryption is never read");
        std::fs::remove_dir_all(&at).unwrap();
    }
}
