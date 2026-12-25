//! A loopback JSON-RPC server that answers `eth_getProof` with the false zero
//! of `vector.json`, and forwards every other method to a Monad node.
//!
//! `cargo run --release --bin proof-server -- --port 18545`
//!
//! It shows what a Monad RPC would return if it answered `eth_getProof` in the
//! Ethereum format after MIP-8: the account proof is real, the storage proof
//! is for the key `keccak256(slot)`, and the value is 0.
use false_zero::{Vector, to_hex};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};

const BLOCK_HEX: &str = "0x7fbf39e";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut port: u16 = 18545;
    let mut vector_path = format!("{}/vector.json", env!("CARGO_MANIFEST_DIR"));
    let mut upstream = "https://rpc.monad.xyz".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => port = args[i + 1].parse().expect("port"),
            "--vector" => vector_path = args[i + 1].clone(),
            "--upstream" => upstream = args[i + 1].clone(),
            other => panic!("unknown argument {other}"),
        }
        i += 2;
    }
    let raw: Value =
        serde_json::from_str(&std::fs::read_to_string(&vector_path).expect("vector.json"))
            .expect("json");
    let v = Vector::load(&vector_path).expect("vector");
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind");
    println!(
        "proof-server listening on http://127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    );
    let strip = |h: String| h.trim_start_matches("0x").to_owned();
    println!(
        "  contract 0x{} holder 0x{} slot {}",
        strip(to_hex(v.usdc)),
        strip(to_hex(v.holder)),
        strip(to_hex(v.false_zero.key))
    );
    let _ = std::io::stdout().flush();

    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let (raw, upstream) = (raw.clone(), upstream.clone());
        std::thread::spawn(move || {
            if let Err(e) = handle(stream, &raw, &upstream) {
                eprintln!("request failed: {e}");
            }
        });
    }
}

fn handle(mut stream: TcpStream, raw: &Value, upstream: &str) -> Result<(), String> {
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    if line.trim().is_empty() {
        return Ok(());
    }
    let mut length = 0usize;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).map_err(|e| e.to_string())? == 0 || h.trim().is_empty() {
            break;
        }
        if let Some((k, val)) = h.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            length = val.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    let req: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let reply = match method {
        "eth_getProof" => match proof(&req, raw) {
            Some(result) => {
                eprintln!("eth_getProof -> false zero (value 0x0)");
                json!({ "jsonrpc": "2.0", "id": id, "result": result })
            }
            None => forward_or_error(&body, upstream, &id, method),
        },
        // Offline only: the balance from the vector, which `tests/vector.rs` proves.
        "eth_call" if upstream.is_empty() => {
            let units: u64 = raw["trueBalance"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            json!({ "jsonrpc": "2.0", "id": id, "result": format!("0x{units:064x}") })
        }
        "eth_getBlockByNumber" => {
            let block = req
                .get("params")
                .and_then(|p| p.get(0))
                .and_then(Value::as_str)
                .unwrap_or("");
            match forward(&body, upstream) {
                Ok(r) if r.get("result").is_some_and(|r| !r.is_null()) => r,
                other => {
                    eprintln!(
                        "eth_getBlockByNumber {block} -> local stub (upstream: {})",
                        other.err().unwrap_or("null".into())
                    );
                    json!({ "jsonrpc": "2.0", "id": id, "result": {
                        "number": BLOCK_HEX,
                        "stateRoot": raw["stateRoot"],
                    }})
                }
            }
        }
        _ => forward_or_error(&body, upstream, &id, method),
    };
    let text = serde_json::to_string(&reply).map_err(|e| e.to_string())?;
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        text.len()
    );
    stream
        .write_all(head.as_bytes())
        .map_err(|e| e.to_string())?;
    stream
        .write_all(text.as_bytes())
        .map_err(|e| e.to_string())?;
    let _ = stream.flush();
    Ok(())
}

/// The `eth_getProof` result for the query in `vector.json`, or `None` to
/// forward to the upstream.
fn proof(req: &Value, raw: &Value) -> Option<Value> {
    let params = req.get("params")?.as_array()?;
    let address = params
        .first()?
        .as_str()?
        .trim_start_matches("0x")
        .to_lowercase();
    let keys = params.get(1)?.as_array()?;
    if address != raw["usdc"].as_str()?.trim_start_matches("0x") {
        return None;
    }
    let slot = raw["storageProof"][0]["key"].as_str()?;
    let asked = keys
        .iter()
        .filter_map(Value::as_str)
        .any(|k| k.to_lowercase() == slot);
    asked.then(|| {
        json!({
            "address": raw["usdc"],
            "accountProof": raw["accountProof"],
            "balance": raw["account"]["balance"],
            "codeHash": raw["account"]["codeHash"],
            "nonce": raw["account"]["nonce"],
            "storageHash": raw["storageRoot"],
            "storageProof": [{
                "key": slot,
                "value": raw["storageProof"][0]["value"],
                "proof": raw["storageProof"][0]["proof"],
            }],
        })
    })
}

/// Forward, and turn a failure into a JSON-RPC error (never a dropped connection).
fn forward_or_error(body: &[u8], upstream: &str, id: &Value, method: &str) -> Value {
    match forward(body, upstream) {
        Ok(v) if v.get("error").is_none() => v,
        Ok(v) => v,
        Err(e) => {
            eprintln!("{method} -> no upstream: {e}");
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": format!("{method}: {e}") } })
        }
    }
}

/// Send the same request to the upstream node with `curl`.
fn forward(body: &[u8], upstream: &str) -> Result<Value, String> {
    if upstream.is_empty() {
        return Err("no upstream".into());
    }
    let out = std::process::Command::new("curl")
        .args([
            "-s",
            "-m",
            "25",
            "-X",
            "POST",
            upstream,
            "-H",
            "content-type: application/json",
            "--data-binary",
            "@-",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.take().unwrap().write_all(body)?;
            c.wait_with_output()
        })
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&text).map_err(|e| format!("upstream: {e}"))
}
