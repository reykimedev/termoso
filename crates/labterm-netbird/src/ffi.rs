//! The Go side (`go/main.go`), loaded on first use (`dlopen`, on Windows
//! `LoadLibraryExW`) so the Go runtime only starts when a host actually uses
//! a VPN network.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::OnceLock;

/// File name of the Go library (`go build -buildmode=c-shared`).
#[cfg(not(windows))]
pub const LIBRARY: &str = "liblabterm_netbird.so";
/// File name of the Go library (`go build -buildmode=c-shared`).
#[cfg(windows)]
pub const LIBRARY: &str = "labterm_netbird.dll";

type StartFn = unsafe extern "C" fn(*const c_char, *mut usize) -> *mut c_char;
type DialFn = unsafe extern "C" fn(usize, *const c_char, c_int, c_int, *mut *mut c_char) -> c_int;
type StopFn = unsafe extern "C" fn(usize);
type FreeFn = unsafe extern "C" fn(*mut c_char);
type LoginBeginFn = unsafe extern "C" fn(*const c_char, *mut usize) -> *mut c_char;
type LoginFinishFn = unsafe extern "C" fn(usize, c_int, *mut c_int) -> *mut c_char;
type LoginCancelFn = unsafe extern "C" fn(usize);
type LoginRedirectFn = unsafe extern "C" fn(usize, *const c_char) -> c_int;
type LoginListenFn = unsafe extern "C" fn(usize, *mut c_int) -> *mut c_char;
type StatusFn = unsafe extern "C" fn(usize, *mut c_int) -> *mut c_char;
type ExtendFn = unsafe extern "C" fn(usize, *const c_char, *mut c_int) -> *mut c_char;
type ProbeFn = unsafe extern "C" fn(usize, *const c_char, c_int, c_int) -> *mut c_char;
type DialConnFn =
    unsafe extern "C" fn(usize, *const c_char, c_int, c_int, *mut *mut c_char) -> usize;
/// The main address of a comma-separated host list (`HOST_SEPARATOR`), for a
/// library from before `tnb_dial_family`, which takes one name only.
fn first_host(host: &str) -> &str {
    host.split(crate::HOST_SEPARATOR).next().unwrap_or(host)
}

/// `tnb_dial_family` / `tnb_dial_conn_family`: the dial with the host's IP
/// version setting (`go/family.go`) before the error pointer.
type DialFamilyFn =
    unsafe extern "C" fn(usize, *const c_char, c_int, c_int, c_int, *mut *mut c_char) -> c_int;
type DialConnFamilyFn =
    unsafe extern "C" fn(usize, *const c_char, c_int, c_int, c_int, *mut *mut c_char) -> usize;
type ConnIoFn = unsafe extern "C" fn(usize, *mut c_char, c_int) -> c_int;
type ConnFn = unsafe extern "C" fn(usize);
type LogCb = unsafe extern "C" fn(*const c_char, c_int);
type SetLogFn = unsafe extern "C" fn(*const c_void);

/// Receives NetBird's own log lines (ICE, relay, handshakes, routes) and
/// passes them to `tracing`, so they reach the debug log; a Windows GUI app
/// has no stderr to read them from. Runs on Go threads.
unsafe extern "C" fn on_log(line: *const c_char, len: c_int) {
    if line.is_null() || len <= 0 {
        return;
    }
    let bytes = unsafe { std::slice::from_raw_parts(line.cast::<u8>(), len as usize) };
    let text = String::from_utf8_lossy(bytes);
    let _ = std::panic::catch_unwind(|| {
        tracing::info!(target: "labterm_netbird::go", "{text}");
    });
}

/// The connection API of `go/conn.go`: bytes cross the FFI instead of a
/// socket pair (Windows has none).
#[derive(Clone, Copy)]
pub(crate) struct ConnApi {
    dial: DialConnFn,
    /// Missing in libraries older than the IPv6/IPv4 race.
    dial_family: Option<DialConnFamilyFn>,
    read: ConnIoFn,
    write: ConnIoFn,
    close_write: ConnFn,
    close: ConnFn,
    free: ConnFn,
}

pub(crate) struct Library {
    start: StartFn,
    /// The socket pair dial; not built on Windows.
    #[cfg_attr(not(unix), allow(dead_code))]
    dial: Option<DialFn>,
    /// The socket pair dial with the IP version; missing in older libraries.
    #[cfg_attr(not(unix), allow(dead_code))]
    dial_family: Option<DialFamilyFn>,
    /// Missing in libraries older than the Windows build.
    conn: Option<ConnApi>,
    stop: StopFn,
    free: FreeFn,
    login_begin: LoginBeginFn,
    login_finish: LoginFinishFn,
    login_cancel: LoginCancelFn,
    /// Optional: older libraries always listen on localhost.
    login_redirect: Option<LoginRedirectFn>,
    login_listen: Option<LoginListenFn>,
    /// Missing in libraries older than the details page.
    status: Option<StatusFn>,
    /// Missing in libraries older than the connection test.
    probe: Option<ProbeFn>,
    /// Missing in libraries older than the ping-based reachability check.
    reach: Option<ProbeFn>,
    /// Missing in libraries older than the login renewal.
    extend: Option<ExtendFn>,
}

// The functions are plain C entry points of a library that is never
// unloaded (a Go runtime cannot be).
unsafe impl Send for Library {}
unsafe impl Sync for Library {}

static LOADED: OnceLock<std::result::Result<Library, String>> = OnceLock::new();

/// Load the library once; later calls return the same result. `path`
/// overrides where to look (tests); otherwise the platform's library search
/// path is used (on Android: the app's native library directory).
pub(crate) fn library(path: Option<&str>) -> std::result::Result<&'static Library, String> {
    LOADED
        .get_or_init(|| unsafe { open(path.unwrap_or(LIBRARY)) })
        .as_ref()
        .map_err(Clone::clone)
}

/// A loaded library that is never unloaded.
struct Handle(*mut c_void);

#[cfg(unix)]
unsafe fn load(path: &str) -> std::result::Result<Handle, String> {
    let c_path = CString::new(path).map_err(|e| e.to_string())?;
    // RTLD_NODELETE: the Go runtime must never be unmapped.
    let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_NODELETE) };
    if handle.is_null() {
        let why = unsafe { libc::dlerror() };
        let why = if why.is_null() {
            "unknown error".to_string()
        } else {
            unsafe { CStr::from_ptr(why) }
                .to_string_lossy()
                .into_owned()
        };
        return Err(why);
    }
    Ok(Handle(handle))
}

#[cfg(unix)]
unsafe fn symbol(handle: &Handle, name: &CStr) -> *mut c_void {
    unsafe { libc::dlsym(handle.0, name.as_ptr()) }
}

#[cfg(windows)]
unsafe fn load(path: &str) -> std::result::Result<Handle, String> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::LibraryLoader::{
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    // Only the library's own folder and System32: a DLL planted in the
    // working directory or on PATH is never picked up. A handle is never
    // freed, so the Go runtime stays mapped.
    let handle = unsafe {
        LoadLibraryExW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if handle.is_null() {
        let code = unsafe { GetLastError() };
        return Err(std::io::Error::from_raw_os_error(code as i32).to_string());
    }
    Ok(Handle(handle))
}

#[cfg(windows)]
unsafe fn symbol(handle: &Handle, name: &CStr) -> *mut c_void {
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
    match unsafe { GetProcAddress(handle.0, name.as_ptr().cast()) } {
        Some(f) => f as *mut c_void,
        None => std::ptr::null_mut(),
    }
}

unsafe fn open(path: &str) -> std::result::Result<Library, String> {
    let handle = unsafe { load(path) }
        .map_err(|why| format!("NetBird is not available in this build ({why})"))?;
    let sym = |name: &str| -> std::result::Result<*mut c_void, String> {
        let c = CString::new(name).expect("symbol name");
        let p = unsafe { symbol(&handle, &c) };
        if p.is_null() {
            Err(format!("NetBird library lacks {name}"))
        } else {
            Ok(p)
        }
    };
    unsafe {
        let conn = match (
            sym("tnb_dial_conn"),
            sym("tnb_conn_read"),
            sym("tnb_conn_write"),
            sym("tnb_conn_close_write"),
            sym("tnb_conn_close"),
            sym("tnb_conn_free"),
        ) {
            (Ok(dial), Ok(read), Ok(write), Ok(close_write), Ok(close), Ok(free)) => {
                Some(ConnApi {
                    dial: std::mem::transmute::<*mut c_void, DialConnFn>(dial),
                    dial_family: sym("tnb_dial_conn_family")
                        .ok()
                        .map(|p| std::mem::transmute::<*mut c_void, DialConnFamilyFn>(p)),
                    read: std::mem::transmute::<*mut c_void, ConnIoFn>(read),
                    write: std::mem::transmute::<*mut c_void, ConnIoFn>(write),
                    close_write: std::mem::transmute::<*mut c_void, ConnFn>(close_write),
                    close: std::mem::transmute::<*mut c_void, ConnFn>(close),
                    free: std::mem::transmute::<*mut c_void, ConnFn>(free),
                })
            }
            _ => None,
        };
        // Missing in libraries older than the debug log hookup.
        if let Ok(p) = sym("tnb_set_log") {
            let set = std::mem::transmute::<*mut c_void, SetLogFn>(p);
            set(on_log as LogCb as *const c_void);
        }
        let dial = sym("tnb_dial")
            .ok()
            .map(|p| std::mem::transmute::<*mut c_void, DialFn>(p));
        if dial.is_none() && conn.is_none() {
            return Err("NetBird library lacks tnb_dial".into());
        }
        let dial_family = sym("tnb_dial_family")
            .ok()
            .map(|p| std::mem::transmute::<*mut c_void, DialFamilyFn>(p));
        Ok(Library {
            start: std::mem::transmute::<*mut c_void, StartFn>(sym("tnb_start")?),
            dial,
            dial_family,
            conn,
            stop: std::mem::transmute::<*mut c_void, StopFn>(sym("tnb_stop")?),
            free: std::mem::transmute::<*mut c_void, FreeFn>(sym("tnb_free")?),
            login_begin: std::mem::transmute::<*mut c_void, LoginBeginFn>(sym("tnb_login_begin")?),
            login_finish: std::mem::transmute::<*mut c_void, LoginFinishFn>(sym(
                "tnb_login_finish",
            )?),
            login_cancel: std::mem::transmute::<*mut c_void, LoginCancelFn>(sym(
                "tnb_login_cancel",
            )?),
            login_redirect: sym("tnb_login_redirect")
                .ok()
                .map(|p| std::mem::transmute::<*mut c_void, LoginRedirectFn>(p)),
            login_listen: sym("tnb_login_listen")
                .ok()
                .map(|p| std::mem::transmute::<*mut c_void, LoginListenFn>(p)),
            status: sym("tnb_status")
                .ok()
                .map(|p| std::mem::transmute::<*mut c_void, StatusFn>(p)),
            probe: sym("tnb_probe")
                .ok()
                .map(|p| std::mem::transmute::<*mut c_void, ProbeFn>(p)),
            reach: sym("tnb_reach")
                .ok()
                .map(|p| std::mem::transmute::<*mut c_void, ProbeFn>(p)),
            extend: sym("tnb_extend")
                .ok()
                .map(|p| std::mem::transmute::<*mut c_void, ExtendFn>(p)),
        })
    }
}

impl Library {
    fn take(&self, s: *mut c_char) -> String {
        if s.is_null() {
            return String::new();
        }
        let out = unsafe { CStr::from_ptr(s) }.to_string_lossy().into_owned();
        unsafe { (self.free)(s) };
        out
    }

    /// Start a node; blocks until it is up. Returns the handle and the
    /// JSON result (`{"private_key":…,"registered":…}`).
    pub(crate) fn start(&self, options_json: &str) -> std::result::Result<(usize, String), String> {
        let c = CString::new(options_json).map_err(|e| e.to_string())?;
        let mut handle: usize = 0;
        let out = unsafe { (self.start)(c.as_ptr(), &mut handle) };
        let text = self.take(out);
        if handle == 0 {
            Err(text)
        } else {
            Ok((handle, text))
        }
    }

    /// Open `host:port` in the node's network as one end of a socket pair;
    /// blocks until connected. `None` when the library has no socket pair
    /// dial (Windows): use [`Self::dial_conn`].
    #[cfg(unix)]
    pub(crate) fn dial(
        &self,
        handle: usize,
        host: &str,
        port: u16,
        timeout_ms: u32,
        family: c_int,
    ) -> Option<std::result::Result<OwnedFd, String>> {
        let dial = self.dial?;
        Some((|| {
            let c = CString::new(host).map_err(|e| e.to_string())?;
            let mut err: *mut c_char = std::ptr::null_mut();
            let timeout = timeout_ms.min(c_int::MAX as u32) as c_int;
            let fd = unsafe {
                match self.dial_family {
                    Some(f) => f(
                        handle,
                        c.as_ptr(),
                        c_int::from(port),
                        timeout,
                        family,
                        &mut err,
                    ),
                    None => {
                        let first = CString::new(first_host(host)).map_err(|e| e.to_string())?;
                        dial(handle, first.as_ptr(), c_int::from(port), timeout, &mut err)
                    }
                }
            };
            if fd < 0 {
                return Err(self.take(err));
            }
            // The Go side handed us this end of the socket pair and forgot it.
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        })())
    }

    /// Open `host:port` in the node's network as a connection handle; blocks
    /// until connected. `None` when the library has no connection API.
    pub(crate) fn dial_conn(
        &'static self,
        handle: usize,
        host: &str,
        port: u16,
        timeout_ms: u32,
        family: c_int,
    ) -> Option<std::result::Result<Conn, String>> {
        let api = self.conn?;
        Some((|| {
            let c = CString::new(host).map_err(|e| e.to_string())?;
            let mut err: *mut c_char = std::ptr::null_mut();
            let timeout = timeout_ms.min(c_int::MAX as u32) as c_int;
            let h = unsafe {
                match api.dial_family {
                    Some(f) => f(
                        handle,
                        c.as_ptr(),
                        c_int::from(port),
                        timeout,
                        family,
                        &mut err,
                    ),
                    None => {
                        let first = CString::new(first_host(host)).map_err(|e| e.to_string())?;
                        (api.dial)(handle, first.as_ptr(), c_int::from(port), timeout, &mut err)
                    }
                }
            };
            if h == 0 {
                return Err(self.take(err));
            }
            Ok(Conn { api, handle: h })
        })())
    }

    /// Stop a node and free its handle.
    pub(crate) fn stop(&self, handle: usize) {
        unsafe { (self.stop)(handle) }
    }

    /// Start an SSO sign-in: returns its handle and the JSON
    /// `{"auth_url":…}` to open in a browser.
    pub(crate) fn login_begin(
        &self,
        options_json: &str,
    ) -> std::result::Result<(usize, String), String> {
        let c = CString::new(options_json).map_err(|e| e.to_string())?;
        let mut handle: usize = 0;
        let out = unsafe { (self.login_begin)(c.as_ptr(), &mut handle) };
        let text = self.take(out);
        if handle == 0 {
            Err(text)
        } else {
            Ok((handle, text))
        }
    }

    /// Wait for the browser to come back and register the peer; blocks.
    /// Returns the JSON `{"private_key":…,"email":…}`.
    pub(crate) fn login_finish(
        &self,
        handle: usize,
        timeout_ms: u32,
    ) -> std::result::Result<String, String> {
        let mut ok: c_int = 0;
        let out = unsafe {
            (self.login_finish)(handle, timeout_ms.min(c_int::MAX as u32) as c_int, &mut ok)
        };
        let text = self.take(out);
        if ok == 1 { Ok(text) } else { Err(text) }
    }

    /// A running node's state as JSON (address, peers).
    pub(crate) fn status(&self, handle: usize) -> std::result::Result<String, String> {
        let Some(status) = self.status else {
            return Err("this NetBird library has no status".into());
        };
        let mut ok: c_int = 0;
        let out = unsafe { status(handle, &mut ok) };
        let text = self.take(out);
        if ok == 1 { Ok(text) } else { Err(text) }
    }

    /// Extend the running node's SSO login when its deadline is near
    /// (JSON in and out, see `go/renew.go`). `None` when the library is
    /// too old to renew.
    pub(crate) fn extend(
        &self,
        handle: usize,
        options_json: &str,
    ) -> Option<std::result::Result<String, String>> {
        let extend = self.extend?;
        let c = match CString::new(options_json) {
            Ok(c) => c,
            Err(e) => return Some(Err(e.to_string())),
        };
        let mut ok: c_int = 0;
        let out = unsafe { extend(handle, c.as_ptr(), &mut ok) };
        let text = self.take(out);
        Some(if ok == 1 { Ok(text) } else { Err(text) })
    }

    /// The connection test's dial to `host:port` (JSON, see `go/probe.go`).
    pub(crate) fn probe(
        &self,
        handle: usize,
        host: &str,
        port: u16,
        timeout_ms: i32,
    ) -> std::result::Result<String, String> {
        let Some(probe) = self.probe else {
            return Err("this NetBird library has no connection test".into());
        };
        let c = CString::new(host).map_err(|e| e.to_string())?;
        let out = unsafe { probe(handle, c.as_ptr(), c_int::from(port), timeout_ms) };
        Ok(self.take(out))
    }

    /// Whether host:port answers without talking to its server (ping, else
    /// a TCP connect closed at once); JSON like [`Self::probe`]. Falls back
    /// to the probe, which reads the SSH banner, in older libraries.
    pub(crate) fn reach(
        &self,
        handle: usize,
        host: &str,
        port: u16,
        timeout_ms: i32,
    ) -> std::result::Result<String, String> {
        let Some(reach) = self.reach else {
            return self.probe(handle, host, port, timeout_ms);
        };
        let c = CString::new(host).map_err(|e| e.to_string())?;
        let out = unsafe { reach(handle, c.as_ptr(), c_int::from(port), timeout_ms) };
        Ok(self.take(out))
    }

    /// Make a waiting [`Self::login_finish`] return; a no-op once it has.
    pub(crate) fn login_cancel(&self, handle: usize) {
        unsafe { (self.login_cancel)(handle) }
    }

    /// Whether the library can hand the sign-in's redirect over from the
    /// app's own web view (else it always listens on localhost).
    pub(crate) fn can_catch_redirect(&self) -> bool {
        self.login_redirect.is_some() && self.login_listen.is_some()
    }

    /// Hand over a URL the app's sign-in web view is about to load; true
    /// when it was the sign-in's redirect (the web view must not load it).
    pub(crate) fn login_redirect(&self, handle: usize, url: &str) -> bool {
        let (Some(f), Ok(c)) = (self.login_redirect, CString::new(url)) else {
            return false;
        };
        unsafe { f(handle, c.as_ptr()) == 1 }
    }

    /// Move a sign-in to a browser outside the app: starts the localhost
    /// listener and returns the JSON `{"auth_url":…}` to open there.
    pub(crate) fn login_listen(&self, handle: usize) -> std::result::Result<String, String> {
        let Some(f) = self.login_listen else {
            return Err("this NetBird library can't switch browsers".into());
        };
        let mut ok: c_int = 0;
        let out = unsafe { f(handle, &mut ok) };
        let text = self.take(out);
        if ok == 1 { Ok(text) } else { Err(text) }
    }
}

/// A connection of `go/conn.go`. Reads and writes may run on two threads at
/// once; the handle is freed on drop, after both have returned.
pub(crate) struct Conn {
    api: ConnApi,
    handle: usize,
}

// The Go side is safe for one reader and one writer at a time, and close
// may be called from any thread.
unsafe impl Send for Conn {}
unsafe impl Sync for Conn {}

impl crate::pump::BlockingConn for Conn {
    fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        let len = buf.len().min(c_int::MAX as usize) as c_int;
        let n = unsafe { (self.api.read)(self.handle, buf.as_mut_ptr().cast(), len) };
        if n < 0 {
            Err(std::io::ErrorKind::ConnectionReset.into())
        } else {
            Ok(n as usize)
        }
    }

    fn write_all(&self, mut buf: &[u8]) -> std::io::Result<()> {
        while !buf.is_empty() {
            let len = buf.len().min(c_int::MAX as usize);
            // The Go side only reads the buffer.
            let r = unsafe {
                (self.api.write)(self.handle, buf.as_ptr().cast_mut().cast(), len as c_int)
            };
            if r < 0 {
                return Err(std::io::ErrorKind::ConnectionReset.into());
            }
            buf = &buf[len..];
        }
        Ok(())
    }

    fn close_write(&self) {
        unsafe { (self.api.close_write)(self.handle) }
    }

    fn close(&self) {
        unsafe { (self.api.close)(self.handle) }
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        unsafe { (self.api.free)(self.handle) }
    }
}
