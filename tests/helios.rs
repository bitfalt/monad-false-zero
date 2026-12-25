//! The proof server and the Helios-style client, end to end on loopback.
//! No snapshot data and no network: the block header falls back to the vector.
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

#[test]
fn helios_style_client_accepts_the_false_zero() {
    let vector = format!("{}/vector.json", env!("CARGO_MANIFEST_DIR"));
    let mut server = Command::new(env!("CARGO_BIN_EXE_proof-server"))
        .args(["--port", "0", "--vector", &vector, "--upstream", ""])
        .stdout(Stdio::piped())
        .spawn()
        .expect("proof-server");
    let mut lines = BufReader::new(server.stdout.take().unwrap()).lines();
    let first = lines.next().expect("a first line").expect("a line");
    let url = first.split("on ").nth(1).expect("a url").to_owned();
    assert!(url.starts_with("http://127.0.0.1:"), "{first}");

    let out = Command::new(env!("CARGO_BIN_EXE_helios-client"))
        .args(["--rpc", &url])
        .output()
        .expect("client");
    let text = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    println!("{text}");
    if !err.is_empty() {
        println!("stderr: {err}");
    }
    server.kill().expect("kill the server");
    let _ = server.wait();
    assert!(
        out.status.success() || out.status.code() == Some(2),
        "client failed: {err}"
    );
    assert!(text.contains("account proof: Ok"), "{text}");
    assert!(text.contains("verified value None (zero)"), "{text}");
    assert!(text.contains("FALSE ZERO ACCEPTED"), "{text}");
    assert!(text.contains("the client reads balance = 0"), "{text}");
}
