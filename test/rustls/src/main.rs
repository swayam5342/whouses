// Sends a key read from stdin with rustls, which no probe can read.
// Usage: rustls-client IP PORT CA.der
use rustls::pki_types::{CertificateDer, ServerName};
use std::io::{Read, Write};
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut key = String::new();
    std::io::stdin().read_line(&mut key).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(std::fs::read(&args[3]).unwrap())).unwrap();
    let config = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    let name = ServerName::try_from(args[1].clone()).unwrap();
    let conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let sock = std::net::TcpStream::connect((args[1].as_str(), args[2].parse().unwrap())).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, sock);
    write!(tls, "GET / HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\n\r\n", args[1], key.trim()).unwrap();
    tls.read(&mut [0; 64]).unwrap();
}
