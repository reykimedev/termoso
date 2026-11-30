//! Native plugin host: runs verified plugins in wasmtime.
//!
//! [`Host::load`] takes a [`VerifiedPackage`] (signature, publisher and wasm hash already checked
//! by `sshplug-abi`), compiles it and refuses any module that imports more than `env.host_random`
//! and `env.host_log` or lacks the ABI exports. [`Plugin::start`] runs one hook call in a fresh
//! instance; the call proceeds in [`Step`]s. When the plugin asks for an effect, the host checks
//! it with the call's [`Policy`] and hands back a [`CheckedEffect`] for the caller to perform
//! (this crate performs nothing itself: no network, no keys, no UI), then [`Call::resume`]
//! continues with the result.
//!
//! Limits per call: linear memory, fuel per step (CPU), number of effects, wall-clock time and
//! message size. Hitting any of them, a trap, a refused effect or a malformed message ends the
//! call with an error; the instance is dropped with it.

use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use sshplug_abi::{
    CheckedEffect, EffectResult, GuestInput, GuestOutput, Manifest, Policy, Refusal, Request,
    VerifiedPackage, exports, imports,
};
use wasmtime::{
    Caller, Config, Engine, ExternType, Linker, Memory, Module, Store, StoreLimits,
    StoreLimitsBuilder, TypedFunc, ValType,
};

/// Resource limits for one hook call.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Most linear memory the instance may grow to.
    pub memory_bytes: usize,
    /// Fuel (roughly, wasm instructions) for each step between two effects.
    pub fuel_per_step: u64,
    /// Most effects one call may ask for.
    pub max_effects: u32,
    /// Longest a call may take from start to finish, including time spent in effects (a sign-in
    /// waits on the user).
    pub wall_clock: Duration,
    /// Largest message in either direction.
    pub max_message: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory_bytes: 64 * 1024 * 1024,
            fuel_per_step: 2_000_000_000,
            max_effects: 32,
            wall_clock: Duration::from_secs(120),
            max_message: sshplug_abi::MAX_MESSAGE_BYTES,
        }
    }
}

/// Why loading or calling a plugin failed.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    /// The module is not a valid plugin.
    #[error("plugin cannot be loaded: {0}")]
    Load(String),
    /// The call could not be set up (hook not implemented, grants beyond the manifest).
    #[error(transparent)]
    Policy(Refusal),
    /// The plugin asked for an effect it may not have.
    #[error("plugin {plugin}: {refusal}")]
    Refused {
        /// Plugin id.
        plugin: String,
        /// What was refused and why.
        refusal: Refusal,
    },
    /// The plugin trapped, ran out of fuel or memory.
    #[error("plugin {plugin} stopped: {message}")]
    Trap {
        /// Plugin id.
        plugin: String,
        /// The trap.
        message: String,
    },
    /// The call hit a limit.
    #[error("plugin {plugin} exceeded the {limit} limit")]
    Limit {
        /// Plugin id.
        plugin: String,
        /// Which limit.
        limit: &'static str,
    },
    /// The plugin broke the message protocol.
    #[error("plugin {plugin} broke the protocol: {message}")]
    Protocol {
        /// Plugin id.
        plugin: String,
        /// What was wrong.
        message: String,
    },
    /// The plugin ended the call with an error of its own.
    #[error("plugin {plugin} failed: {message}")]
    Plugin {
        /// Plugin id.
        plugin: String,
        /// Its message.
        message: String,
    },
    /// The call is already over.
    #[error("the call is already over")]
    Finished,
}

/// What a step of a call produced.
#[derive(Debug)]
pub enum Step {
    /// The hook's result.
    Done(Value),
    /// An effect that passed the policy; perform it and [`Call::resume`] with the result.
    Effect(CheckedEffect),
}

/// Compiles and runs plugins. One per process is enough.
#[derive(Clone)]
pub struct Host {
    engine: Engine,
    limits: Limits,
}

impl Host {
    /// A host with these limits.
    pub fn new(limits: Limits) -> Result<Self, HostError> {
        let mut config = Config::new();
        // Threads, the component model and GC are not compiled in (see Cargo.toml features), so
        // a module that needs them fails to compile instead of widening what a plugin can do.
        config.consume_fuel(true);
        #[cfg(target_os = "ios")]
        config
            .target("pulley64")
            .map_err(|e| HostError::Load(e.to_string()))?;
        let engine = Engine::new(&config).map_err(|e| HostError::Load(e.to_string()))?;
        Ok(Self { engine, limits })
    }

    /// Compile a verified package and check its imports and exports.
    pub fn load(&self, package: VerifiedPackage) -> Result<Plugin, HostError> {
        let module =
            Module::new(&self.engine, &package.wasm).map_err(|e| HostError::Load(e.to_string()))?;
        check_interface(&module)?;
        Ok(Plugin {
            host: self.clone(),
            module,
            manifest: package.manifest,
        })
    }
}

/// The wasm types the ABI expects.
fn check_interface(module: &Module) -> Result<(), HostError> {
    let bad = |m: String| Err(HostError::Load(m));
    for import in module.imports() {
        let allowed = match (import.module(), import.name(), import.ty()) {
            (imports::MODULE, imports::RANDOM, ExternType::Func(f)) => {
                f.params().map(|p| p.is_i32()).eq([true, true]) && f.results().len() == 0
            }
            (imports::MODULE, imports::LOG, ExternType::Func(f)) => {
                f.params().map(|p| p.is_i32()).eq([true, true, true]) && f.results().len() == 0
            }
            _ => false,
        };
        if !allowed {
            return bad(format!(
                "import {}.{} is not part of the ABI",
                import.module(),
                import.name()
            ));
        }
    }
    let export = |name: &str| module.get_export(name);
    if !matches!(export(exports::MEMORY), Some(ExternType::Memory(_))) {
        return bad("no exported memory".into());
    }
    match export(exports::ALLOC) {
        Some(ExternType::Func(f))
            if f.params().map(|p| p.is_i32()).eq([true])
                && f.results().map(|r| r.is_i32()).eq([true]) => {}
        _ => return bad(format!("no {}(i32) -> i32 export", exports::ALLOC)),
    }
    match export(exports::CALL) {
        Some(ExternType::Func(f))
            if f.params().map(|p| p.is_i32()).eq([true, true])
                && f.results().map(|r| matches!(r, ValType::I64)).eq([true]) => {}
        _ => return bad(format!("no {}(i32, i32) -> i64 export", exports::CALL)),
    }
    Ok(())
}

/// A loaded plugin.
pub struct Plugin {
    host: Host,
    module: Module,
    manifest: Manifest,
}

struct CallState {
    limits: StoreLimits,
    plugin: String,
}

impl Plugin {
    /// Its manifest.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Start a hook call. `policy` decides on every effect; it also names the hook. `settings`
    /// are the plugin's own settings for the vault of the host being worked on.
    pub fn start(
        &self,
        policy: Policy,
        input: Value,
        settings: Map<String, Value>,
        now: i64,
    ) -> Result<(Call, Step), HostError> {
        if policy.manifest() != &self.manifest {
            return Err(HostError::Policy(Refusal {
                kind: None,
                reason: "policy is for another plugin".into(),
            }));
        }
        let id = self.manifest.id.clone();
        let trap = |e: wasmtime::Error| HostError::Trap {
            plugin: id.clone(),
            message: e.to_string(),
        };
        let limits = &self.host.limits;
        let mut store = Store::new(
            &self.host.engine,
            CallState {
                limits: StoreLimitsBuilder::new()
                    .memory_size(limits.memory_bytes)
                    .memories(1)
                    .tables(4)
                    .table_elements(100_000)
                    .instances(1)
                    .build(),
                plugin: id.clone(),
            },
        );
        store.limiter(|s| &mut s.limits);
        store.set_fuel(limits.fuel_per_step).map_err(trap)?;

        let mut linker: Linker<CallState> = Linker::new(&self.host.engine);
        linker
            .func_wrap(imports::MODULE, imports::RANDOM, host_random)
            .and_then(|l| l.func_wrap(imports::MODULE, imports::LOG, host_log))
            .map_err(|e| HostError::Load(e.to_string()))?;
        let instance = linker.instantiate(&mut store, &self.module).map_err(trap)?;
        let memory = instance
            .get_memory(&mut store, exports::MEMORY)
            .ok_or_else(|| HostError::Load("no exported memory".into()))?;
        let alloc = instance
            .get_typed_func::<i32, i32>(&mut store, exports::ALLOC)
            .map_err(|e| HostError::Load(e.to_string()))?;
        let call_fn = instance
            .get_typed_func::<(i32, i32), i64>(&mut store, exports::CALL)
            .map_err(|e| HostError::Load(e.to_string()))?;

        let mut call = Call {
            store,
            memory,
            alloc,
            call: call_fn,
            policy,
            limits: limits.clone(),
            effects: 0,
            started: Instant::now(),
            finished: false,
            version: self.manifest.version.clone(),
        };
        let hook = call.policy.hook();
        tracing::info!(target: "sshplug", plugin = %id, version = %call.version, hook = hook.as_str(), "hook call");
        let first = GuestInput::Request(Request {
            hook,
            input,
            settings,
            now,
        });
        let step = call.step(&first)?;
        Ok((call, step))
    }
}

/// One running hook call. Dropping it ends the call.
pub struct Call {
    store: Store<CallState>,
    memory: Memory,
    alloc: TypedFunc<i32, i32>,
    call: TypedFunc<(i32, i32), i64>,
    policy: Policy,
    limits: Limits,
    effects: u32,
    started: Instant,
    finished: bool,
    version: String,
}

impl Call {
    /// Continue after the effect returned by the last step, with its outcome.
    pub fn resume(&mut self, result: EffectResult) -> Result<Step, HostError> {
        self.step(&GuestInput::EffectResult(result))
    }

    /// Effects performed so far.
    pub fn effects(&self) -> u32 {
        self.effects
    }

    fn plugin(&self) -> String {
        self.store.data().plugin.clone()
    }

    fn step(&mut self, input: &GuestInput) -> Result<Step, HostError> {
        if self.finished {
            return Err(HostError::Finished);
        }
        // Any error below ends the call for good.
        self.finished = true;
        let plugin = self.plugin();
        let limit = |limit| HostError::Limit {
            plugin: plugin.clone(),
            limit,
        };
        let trap = |e: wasmtime::Error| {
            let message = match e.downcast_ref::<wasmtime::Trap>() {
                Some(wasmtime::Trap::OutOfFuel) => "ran out of fuel (CPU limit)".to_string(),
                _ => format!("{e:#}"),
            };
            HostError::Trap {
                plugin: plugin.clone(),
                message,
            }
        };
        let protocol = |message: String| HostError::Protocol {
            plugin: plugin.clone(),
            message,
        };
        if self.started.elapsed() > self.limits.wall_clock {
            return Err(limit("time"));
        }

        let bytes = serde_json::to_vec(input).map_err(|e| protocol(e.to_string()))?;
        if bytes.len() > self.limits.max_message {
            return Err(limit("message size"));
        }
        self.store
            .set_fuel(self.limits.fuel_per_step)
            .map_err(trap)?;
        let ptr = self
            .alloc
            .call(&mut self.store, bytes.len() as i32)
            .map_err(trap)?;
        self.memory
            .write(&mut self.store, ptr as u32 as usize, &bytes)
            .map_err(|_| protocol("plugin_alloc returned a buffer outside memory".into()))?;
        let packed = self
            .call
            .call(&mut self.store, (ptr, bytes.len() as i32))
            .map_err(trap)? as u64;
        let (out_ptr, out_len) = ((packed >> 32) as usize, (packed & 0xffff_ffff) as usize);
        if out_len > self.limits.max_message {
            return Err(limit("message size"));
        }
        let out = self
            .memory
            .data(&self.store)
            .get(out_ptr..out_ptr.saturating_add(out_len))
            .ok_or_else(|| protocol("output outside memory".into()))?;
        let output: GuestOutput = serde_json::from_slice(out)
            .map_err(|e| protocol(format!("output is not a message: {e}")))?;

        let hook = self.policy.hook().as_str();
        match output {
            GuestOutput::Done(v) => {
                tracing::info!(target: "sshplug", plugin = %plugin, version = %self.version, hook, effects = self.effects, "hook call done");
                Ok(Step::Done(v))
            }
            GuestOutput::Error(message) => {
                tracing::info!(target: "sshplug", plugin = %plugin, version = %self.version, hook, "hook call failed");
                Err(HostError::Plugin { plugin, message })
            }
            GuestOutput::Effect(effect) => {
                self.effects += 1;
                if self.effects > self.limits.max_effects {
                    return Err(limit("effect count"));
                }
                let kind = effect.kind();
                match self.policy.check(effect) {
                    Ok(checked) => {
                        // Metadata only: never arguments, bodies or results.
                        tracing::info!(target: "sshplug", plugin = %plugin, version = %self.version, hook, effect = ?kind, origin = checked.origin.as_deref().unwrap_or(""), "effect allowed");
                        self.finished = false;
                        Ok(Step::Effect(checked))
                    }
                    Err(refusal) => {
                        tracing::warn!(target: "sshplug", plugin = %plugin, version = %self.version, hook, effect = ?kind, reason = %refusal.reason, "effect refused");
                        Err(HostError::Refused { plugin, refusal })
                    }
                }
            }
        }
    }
}

fn host_random(mut caller: Caller<'_, CallState>, ptr: i32, len: i32) -> wasmtime::Result<()> {
    if len < 0 || len as u32 > imports::MAX_RANDOM {
        return Err(wasmtime::Error::msg("host_random: len out of range"));
    }
    let mut buf = vec![0u8; len as usize];
    getrandom::fill(&mut buf).map_err(|e| wasmtime::Error::msg(format!("host_random: {e}")))?;
    let memory = exported_memory(&mut caller)?;
    memory
        .write(&mut caller, ptr as u32 as usize, &buf)
        .map_err(|_| wasmtime::Error::msg("host_random: buffer outside memory"))
}

fn host_log(
    mut caller: Caller<'_, CallState>,
    level: i32,
    ptr: i32,
    len: i32,
) -> wasmtime::Result<()> {
    let len = (len.max(0) as u32).min(imports::MAX_LOG) as usize;
    let memory = exported_memory(&mut caller)?;
    let start = ptr as u32 as usize;
    let line = memory
        .data(&caller)
        .get(start..start.saturating_add(len))
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .ok_or_else(|| wasmtime::Error::msg("host_log: buffer outside memory"))?;
    let plugin = &caller.data().plugin;
    match level {
        2 => tracing::warn!(target: "sshplug::guest", plugin = %plugin, "{line}"),
        1 => tracing::info!(target: "sshplug::guest", plugin = %plugin, "{line}"),
        _ => tracing::debug!(target: "sshplug::guest", plugin = %plugin, "{line}"),
    }
    Ok(())
}

fn exported_memory(caller: &mut Caller<'_, CallState>) -> wasmtime::Result<Memory> {
    caller
        .get_export(exports::MEMORY)
        .and_then(|e| e.into_memory())
        .ok_or_else(|| wasmtime::Error::msg("no exported memory"))
}
