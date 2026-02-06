use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct AdminReq {
    pub id: String,
    pub cmd: String,
    pub args: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AdminResp {
    pub id: String,
    pub ok: bool,
    pub result: serde_json::Value,
    pub error: Option<String>,
}

pub fn serve(path: &Path) -> std::io::Result<()> {
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    let listener = UnixListener::bind(path)?;
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                std::thread::spawn(move || {
                    let _ = handle(s);
                });
            }
            Err(_) => continue,
        }
    }
    Ok(())
}

fn handle(mut stream: UnixStream) -> std::io::Result<()> {
    let mut line = String::new();
    let mut reader = BufReader::new(stream.try_clone()?);
    reader.read_line(&mut line)?;
    let req: Result<AdminReq, _> = serde_json::from_str(&line);
    let resp = match req {
        Ok(r) => AdminResp {
            id: r.id,
            ok: true,
            result: serde_json::json!({"ack": r.cmd}),
            error: None,
        },
        Err(e) => AdminResp {
            id: "unknown".into(),
            ok: false,
            result: serde_json::json!({}),
            error: Some(e.to_string()),
        },
    };
    let s = serde_json::to_string(&resp)?;
    stream.write_all(s.as_bytes())?;
    stream.write_all(b"\n")?;
    Ok(())
}
