use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { LIVE.fetch_add(l.size(), Ordering::Relaxed); unsafe { System.alloc(l) } }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { LIVE.fetch_sub(l.size(), Ordering::Relaxed); unsafe { System.dealloc(p, l) } }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        LIVE.fetch_add(n, Ordering::Relaxed); LIVE.fetch_sub(l.size(), Ordering::Relaxed); unsafe { System.realloc(p, l, n) } }
}
#[global_allocator]
static A: Counting = Counting;

const MIN: Duration = Duration::from_millis(400);
fn rate(name: &str, unit: &str, mult: f64, mut f: impl FnMut()) {
    let t = Instant::now();
    let mut n = 0u64;
    while t.elapsed() < MIN { f(); n += 1; }
    println!("{name} {} {unit}", n as f64 / t.elapsed().as_secs_f64() * mult);
}

fn load(kind: &str) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, CertificateDer<'static>) {
    let d = format!("{}/pki/", std::env::var("PKI").unwrap());
    let leaf = CertificateDer::from_pem_file(format!("{d}{kind}_leaf.pem")).unwrap();
    let root = CertificateDer::from_pem_file(format!("{d}{kind}_root.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_file(format!("{d}{kind}_leaf.key")).unwrap();
    (vec![leaf], key, root)
}

fn provider(which: &str) -> Arc<rustls::crypto::CryptoProvider> {
    match which {
        "awslc" => Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        _ => Arc::new(rustls_rustcrypto::provider()),
    }
}

fn pump(c: &mut ClientConnection, s: &mut ServerConnection, client_ns: &mut u128) {
    let mut buf = Vec::with_capacity(8192);
    loop {
        let mut progressed = false;
        let t = Instant::now();
        buf.clear();
        while c.wants_write() { c.write_tls(&mut buf).unwrap(); progressed = true; }
        *client_ns += t.elapsed().as_nanos();
        if !buf.is_empty() { let mut r = &buf[..]; while !r.is_empty() { s.read_tls(&mut r).unwrap(); s.process_new_packets().unwrap(); } }
        buf.clear();
        while s.wants_write() { s.write_tls(&mut buf).unwrap(); progressed = true; }
        if !buf.is_empty() {
            let t = Instant::now();
            let mut r = &buf[..]; while !r.is_empty() { c.read_tls(&mut r).unwrap(); c.process_new_packets().unwrap(); }
            *client_ns += t.elapsed().as_nanos();
        }
        if !c.is_handshaking() && !s.is_handshaking() && !c.wants_write() && !s.wants_write() { break; }
        if !progressed { break; }
    }
}

fn handshake_bench(which: &str, kind: &str, chacha_only: bool) {
    let (chain, key, root) = load(kind);
    let mut p = (*provider(which)).clone();
    if chacha_only {
        p.cipher_suites.retain(|s| s.suite() == rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    }
    let p = Arc::new(p);
    let mut store = RootCertStore::empty();
    store.add(root).unwrap();
    let mut cc = ClientConfig::builder_with_provider(p.clone()).with_safe_default_protocol_versions().unwrap()
        .with_root_certificates(store).with_no_client_auth();
    cc.resumption = rustls::client::Resumption::disabled();
    let ccfg = Arc::new(cc);
    let mut sc = ServerConfig::builder_with_provider(p.clone()).with_safe_default_protocol_versions().unwrap()
        .with_no_client_auth().with_single_cert(chain, key).unwrap();
    sc.send_tls13_tickets = 0;
    let scfg = Arc::new(sc);
    let name: ServerName = "test.example".try_into().unwrap();
    let mut client_ns = 0u128;
    let t0 = Instant::now();
    let mut n = 0u64;
    while t0.elapsed() < Duration::from_millis(800) {
        let mut c = ClientConnection::new(ccfg.clone(), name.clone()).unwrap();
        let mut s = ServerConnection::new(scfg.clone()).unwrap();
        pump(&mut c, &mut s, &mut client_ns);
        n += 1;
    }
    let el = t0.elapsed().as_secs_f64();
    let tag = if chacha_only { "_chacha" } else { "" };
    println!("hs_{which}_{kind}{tag}_both {} hs/s", n as f64 / el);
    println!("hs_{which}_{kind}{tag}_client {} hs/s", n as f64 / (client_ns as f64 / 1e9));
}

fn bulk(which: &str, chacha: bool) {
    let (chain, key, root) = load("ed");
    let mut p = (*provider(which)).clone();
    p.cipher_suites.retain(|s| (s.suite() == rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256) == chacha && s.tls13().is_some());
    let p = Arc::new(p);
    let mut store = RootCertStore::empty(); store.add(root).unwrap();
    let ccfg = Arc::new(ClientConfig::builder_with_provider(p.clone()).with_safe_default_protocol_versions().unwrap().with_root_certificates(store).with_no_client_auth());
    let scfg = Arc::new(ServerConfig::builder_with_provider(p.clone()).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_single_cert(chain, key).unwrap());
    let mut c = ClientConnection::new(ccfg, "test.example".try_into().unwrap()).unwrap();
    let mut s = ServerConnection::new(scfg).unwrap();
    let mut ns = 0u128;
    pump(&mut c, &mut s, &mut ns);
    let mut buf = Vec::new();
    let data = vec![0x5au8; 16000];
    let mut sink = vec![0u8; 20000];
    let mut enc_ns = 0u128; let mut dec_ns = 0u128; let mut bytes = 0u64;
    let t0 = Instant::now();
    while t0.elapsed() < MIN {
        let t = Instant::now();
        c.writer().write_all(&data).unwrap();
        buf.clear(); while c.wants_write() { c.write_tls(&mut buf).unwrap(); }
        enc_ns += t.elapsed().as_nanos();
        let t = Instant::now();
        let mut r = &buf[..]; while !r.is_empty() { s.read_tls(&mut r).unwrap(); s.process_new_packets().unwrap(); }
        let mut got = 0; while got < data.len() { got += s.reader().read(&mut sink).unwrap(); }
        dec_ns += t.elapsed().as_nanos();
        bytes += data.len() as u64;
    }
    let n = if chacha { "chacha" } else { "aes128gcm" };
    println!("bulk_{which}_{n}_seal {} MB/s", bytes as f64 / (enc_ns as f64 / 1e9) / 1e6);
    println!("bulk_{which}_{n}_open {} MB/s", bytes as f64 / (dec_ns as f64 / 1e9) / 1e6);
}

fn prims() {
    use sha2::Digest;
    let data = vec![0x5au8; 16384];
    rate("rc_sha256_16k", "MB/s", 16384.0 / 1e6, || { std::hint::black_box(sha2::Sha256::digest(&data)); });
    rate("rc_sha512_16k", "MB/s", 16384.0 / 1e6, || { std::hint::black_box(sha2::Sha512::digest(&data)); });
    use chacha20poly1305::{aead::{AeadInPlace, KeyInit}, ChaCha20Poly1305, Nonce};
    let c = ChaCha20Poly1305::new(&[7u8; 32].into());
    let mut buf = data.clone();
    rate("rc_chacha20poly1305_seal_16k", "MB/s", 16384.0 / 1e6, || { let t = c.encrypt_in_place_detached(&Nonce::from([9u8;12]), &[3u8;13], &mut buf).unwrap(); std::hint::black_box(t); });
    use aes_gcm::Aes128Gcm;
    let a = Aes128Gcm::new(&[7u8; 16].into());
    rate("rc_aes128gcm_seal_16k", "MB/s", 16384.0 / 1e6, || { let t = a.encrypt_in_place_detached(&Nonce::from([9u8;12]), &[3u8;13], &mut buf).unwrap(); std::hint::black_box(t); });
    let sk = [0x42u8; 32];
    let pk = x25519_dalek::x25519(sk, x25519_dalek::X25519_BASEPOINT_BYTES);
    rate("rc_x25519", "ops/s", 1.0, || { std::hint::black_box(x25519_dalek::x25519(sk, pk)); });
    use ed25519_dalek::{Signer, Verifier, SigningKey};
    let k = SigningKey::from_bytes(&[1u8; 32]); let sig = k.sign(b"hello"); let vk = k.verifying_key();
    rate("rc_ed25519_verify", "ops/s", 1.0, || { vk.verify(b"hello", &sig).unwrap(); });
    {
        use p256::ecdsa::{SigningKey, signature::{Signer, Verifier}};
        let k = SigningKey::from_bytes(&[3u8; 32].into()).unwrap(); let sig: p256::ecdsa::Signature = k.sign(b"hello"); let vk = *k.verifying_key();
        rate("rc_p256_verify", "ops/s", 1.0, || { vk.verify(b"hello", &sig).unwrap(); });
    }
}

fn mem(which: &str, kind: &str) {
    let (chain, key, root) = load(kind);
    let p = provider(which);
    let mut store = RootCertStore::empty(); store.add(root).unwrap();
    let ccfg = Arc::new(ClientConfig::builder_with_provider(p.clone()).with_safe_default_protocol_versions().unwrap().with_root_certificates(store).with_no_client_auth());
    let scfg = Arc::new(ServerConfig::builder_with_provider(p.clone()).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_single_cert(chain, key).unwrap());
    let n = 200;
    let before = LIVE.load(Ordering::Relaxed);
    let mut keep = Vec::new();
    for _ in 0..n {
        let mut c = ClientConnection::new(ccfg.clone(), "test.example".try_into().unwrap()).unwrap();
        let mut s = ServerConnection::new(scfg.clone()).unwrap();
        let mut ns = 0u128;
        pump(&mut c, &mut s, &mut ns);
        drop(s);
        keep.push(Box::new(c));
    }
    let after = LIVE.load(Ordering::Relaxed);
    println!("mem_{which}_{kind} {} bytes_per_client_connection_heap_after_handshake", (after - before) as f64 / n as f64);
    println!("mem_struct_sizeof_ClientConnection {} bytes", std::mem::size_of::<ClientConnection>());
    drop(keep);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        "mem" => mem(&a[2], &a[3]),
        "prims" => prims(),
        "hs" => handshake_bench(&a[2], &a[3], a.get(4).is_some()),
        "bulk" => bulk(&a[2], a[3] == "chacha"),
        _ => {}
    }
}
