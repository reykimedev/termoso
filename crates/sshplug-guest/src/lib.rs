//! Write a plugin.
//!
//! A plugin is an `async fn(Request) -> Result<Value, String>`. Inside it, [`effect`] (or a helper
//! such as [`fetch`]) asks the host for one effect and waits for its result. Under the hood the
//! host and the plugin take turns: `plugin_call` polls the handler until it either finishes or
//! waits on an effect, returns that effect to the host, and resumes when the host calls again
//! with the result. There is no runtime and no threads; nothing else may be awaited.
//!
//! ```ignore
//! async fn handle(req: sshplug_guest::Request) -> Result<serde_json::Value, String> {
//!     let page = sshplug_guest::fetch("https://id.example.com/.well-known/openid-configuration").await?;
//!     Ok(page)
//! }
//! sshplug_guest::export_plugin!(handle);
//! ```

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

pub use serde_json::{Value, json};
pub use sshplug_abi::message::CertTemplate;
pub use sshplug_abi::{Effect, EffectResult, GuestInput, GuestOutput, Hook, Request};

type HandlerFuture = Pin<Box<dyn Future<Output = Result<Value, String>>>>;

#[derive(Default)]
struct State {
    /// Buffer the host writes the next input into.
    input: Vec<u8>,
    /// The last output; it stays alive until the next call so the host can read it.
    output: Vec<u8>,
    /// The running hook call.
    task: Option<HandlerFuture>,
    /// Effect the task is waiting on, not yet handed to the host.
    pending: Option<Effect>,
    /// Result the host sent for that effect, not yet taken by the task.
    result: Option<EffectResult>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

/// Ask the host for `effect` and wait for its result.
pub fn effect(effect: Effect) -> impl Future<Output = EffectResult> {
    EffectFuture {
        effect: Some(effect),
    }
}

struct EffectFuture {
    effect: Option<Effect>,
}

impl Future for EffectFuture {
    type Output = EffectResult;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<EffectResult> {
        if let Some(e) = self.effect.take() {
            STATE.with_borrow_mut(|s| s.pending = Some(e));
            return Poll::Pending;
        }
        match STATE.with_borrow_mut(|s| s.result.take()) {
            Some(r) => Poll::Ready(r),
            None => Poll::Pending,
        }
    }
}

/// `GET url`; the response as `{"status", "headers", "body"}`.
pub async fn fetch(url: &str) -> Result<Value, String> {
    ok(effect(Effect::HttpFetch {
        method: "GET".into(),
        url: url.into(),
        headers: vec![],
        body: None,
    })
    .await)
}

/// Show `text` to the user.
pub async fn notice(text: &str) -> Result<(), String> {
    ok(effect(Effect::UiNotice { text: text.into() }).await).map(|_| ())
}

/// The `Ok` value of an effect result, or its error message.
pub fn ok(result: EffectResult) -> Result<Value, String> {
    match result {
        EffectResult::Ok(v) => Ok(v),
        EffectResult::Error(e) => Err(e),
    }
}

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn host_random(ptr: *mut u8, len: i32);
    fn host_log(level: i32, ptr: *const u8, len: i32);
}

/// Fill `buf` with secure randomness from the host (at most 1024 bytes per call; longer buffers
/// are filled in pieces).
pub fn random(buf: &mut [u8]) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = buf;
        panic!("sshplug_guest::random only works inside a plugin host");
    }
    #[cfg(target_arch = "wasm32")]
    for chunk in buf.chunks_mut(sshplug_abi::imports::MAX_RANDOM as usize) {
        // SAFETY: the host writes exactly `chunk.len()` bytes into our own memory.
        unsafe { host_random(chunk.as_mut_ptr(), chunk.len() as i32) };
    }
}

/// Log levels for [`log`].
#[derive(Debug, Clone, Copy)]
pub enum Level {
    /// Debug.
    Debug = 0,
    /// Info.
    Info = 1,
    /// Warning.
    Warn = 2,
}

/// Write a line to the host's log. Never log secrets: the host's log is not encrypted.
pub fn log(level: Level, line: &str) {
    #[cfg(target_arch = "wasm32")]
    // SAFETY: the host only reads `line.len()` bytes from our memory.
    unsafe {
        host_log(level as i32, line.as_ptr(), line.len() as i32)
    };
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (level, line);
}

#[doc(hidden)]
pub fn __alloc(len: i32) -> i32 {
    STATE.with_borrow_mut(|s| {
        s.input = vec![0; len.max(0) as usize];
        s.input.as_mut_ptr() as usize as i32
    })
}

#[doc(hidden)]
pub fn __call(ptr: i32, len: i32, start: fn(Request) -> HandlerFuture) -> i64 {
    let output = step(ptr, len, start);
    let bytes = serde_json::to_vec(&output)
        .unwrap_or_else(|_| br#"{"error":"plugin output could not be encoded"}"#.to_vec());
    STATE.with_borrow_mut(|s| {
        s.output = bytes;
        ((s.output.as_ptr() as usize as i64) << 32) | s.output.len() as i64
    })
}

fn step(ptr: i32, len: i32, start: fn(Request) -> HandlerFuture) -> GuestOutput {
    let input = STATE.with_borrow(|s| {
        let at = s.input.as_ptr() as usize as i32;
        (at == ptr && len >= 0 && len as usize <= s.input.len())
            .then(|| serde_json::from_slice::<GuestInput>(&s.input[..len as usize]))
    });
    let input = match input {
        Some(Ok(i)) => i,
        Some(Err(e)) => return GuestOutput::Error(format!("bad input: {e}")),
        None => {
            return GuestOutput::Error("input is not in the buffer plugin_alloc returned".into());
        }
    };
    let mut task = match input {
        GuestInput::Request(req) => {
            STATE.with_borrow_mut(|s| {
                s.pending = None;
                s.result = None;
            });
            start(req)
        }
        GuestInput::EffectResult(r) => match STATE.with_borrow_mut(|s| s.task.take()) {
            Some(t) => {
                STATE.with_borrow_mut(|s| s.result = Some(r));
                t
            }
            None => return GuestOutput::Error("effect result without a running call".into()),
        },
    };
    // The task is taken out of STATE while it runs, so effects can borrow STATE themselves.
    let mut cx = Context::from_waker(Waker::noop());
    match task.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(v)) => GuestOutput::Done(v),
        Poll::Ready(Err(e)) => GuestOutput::Error(e),
        Poll::Pending => match STATE.with_borrow_mut(|s| s.pending.take()) {
            Some(e) => {
                STATE.with_borrow_mut(|s| s.task = Some(task));
                GuestOutput::Effect(e)
            }
            None => {
                GuestOutput::Error("the plugin waited on something that is not an effect".into())
            }
        },
    }
}

/// Export `plugin_alloc` and `plugin_call` for an `async fn(Request) -> Result<Value, String>`.
#[macro_export]
macro_rules! export_plugin {
    ($handler:path) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn plugin_alloc(len: i32) -> i32 {
            $crate::__alloc(len)
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn plugin_call(ptr: i32, len: i32) -> i64 {
            fn start(
                req: $crate::Request,
            ) -> ::std::pin::Pin<
                ::std::boxed::Box<
                    dyn ::std::future::Future<
                            Output = ::std::result::Result<$crate::Value, ::std::string::String>,
                        >,
                >,
            > {
                ::std::boxed::Box::pin($handler(req))
            }
            $crate::__call(ptr, len, start)
        }
    };
}
