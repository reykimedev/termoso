//! The plugin the host's tests load. `input.do` picks a behaviour, including misbehaviour the
//! host must contain (endless loops, memory hogs, effect floods, panics).

use sshplug_guest::{
    CertTemplate, Effect, Request, Value, effect, fetch, json, notice, ok, random,
};

async fn handle(req: Request) -> Result<Value, String> {
    let what = req
        .input
        .get("do")
        .and_then(Value::as_str)
        .unwrap_or("echo")
        .to_string();
    let arg = |k: &str| {
        req.input
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    match what.as_str() {
        "echo" => Ok(
            json!({"hook": req.hook.as_str(), "input": req.input, "settings": req.settings, "now": req.now}),
        ),
        "fetch" => fetch(&arg("url")).await,
        "two_fetches" => {
            let a = fetch(&arg("url")).await?;
            let b = fetch(&arg("url2")).await?;
            Ok(json!([a, b]))
        }
        "random" => {
            let mut buf = [0u8; 2000];
            random(&mut buf);
            Ok(json!({"len": buf.len(), "nonzero": buf.iter().filter(|b| **b != 0).count()}))
        }
        "certify" => {
            let t: CertTemplate =
                serde_json::from_value(req.input["template"].clone()).map_err(|e| e.to_string())?;
            ok(effect(Effect::SshCertify(t)).await)
        }
        "exec" => ok(effect(Effect::SshExec {
            script: arg("script"),
        })
        .await),
        "flood" => {
            for i in 0..1000 {
                notice(&format!("notice {i}")).await?;
            }
            Ok(Value::Null)
        }
        "spin" => {
            let mut x: u64 = 0;
            loop {
                x = std::hint::black_box(x.wrapping_add(1));
            }
        }
        "grow" => {
            let mut hog: Vec<Vec<u8>> = Vec::new();
            loop {
                hog.push(vec![1; 8 * 1024 * 1024]);
                std::hint::black_box(&hog);
            }
        }
        "panic" => panic!("test plugin panicked"),
        "huge_output" => Ok(Value::String("x".repeat(2 * 1024 * 1024))),
        other => Err(format!("unknown behaviour {other}")),
    }
}

sshplug_guest::export_plugin!(handle);
