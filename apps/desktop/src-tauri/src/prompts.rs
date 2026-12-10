//! Questions the core needs answered by a human (unknown host key, password,
//! keyboard-interactive). Rust emits a `prompt` event and parks the connection
//! future until the UI calls `prompt_answer` (or the session is cancelled).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use labterm_core::hostkey::{HostKeyDecision, HostKeyPrompt, HostKeyVerdict};
use labterm_core::ssh::{InteractivePrompt, InteractiveQuestion};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, Runtime};
use tokio::sync::oneshot;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const PROMPT_EVENT: &str = "prompt";
pub const PROMPT_CLOSED_EVENT: &str = "prompt-closed";

/// One prompt shown to the user.
#[derive(Debug, Clone, Serialize)]
pub struct Prompt {
    pub id: Uuid,
    /// Session the prompt belongs to (so the UI can render it in that tab).
    pub session_id: Uuid,
    /// `user@host:port` or a label.
    pub target: String,
    /// Window that shows the session, so only that window asks.
    pub window: String,
    #[serde(flatten)]
    pub request: PromptRequest,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PromptRequest {
    HostKey {
        verdict: HostKeyVerdict,
    },
    /// A TLS server (WebDAV) presented a certificate the public roots do not
    /// vouch for; answered like a host key (reject / once / pin).
    Certificate {
        host: String,
        fingerprint: String,
    },
    /// The host has no username configured: ask which account to log in
    /// as. Answered with [`PromptAnswer::Secret`] (`remember` saves it on
    /// the host's identity).
    Username {
        host: String,
        retry: bool,
    },
    Password {
        username: String,
        retry: bool,
    },
    Passphrase {
        key_label: String,
    },
    /// FIDO2 security key wants its client PIN. `retries` is what the token
    /// reported after a wrong PIN, when it did.
    Pin {
        key_label: String,
        retry: bool,
        retries: Option<i32>,
    },
    Interactive {
        name: String,
        instructions: String,
        questions: Vec<Question>,
    },
    /// A local program asked our SSH agent to sign with a vault key.
    /// Answered with [`PromptAnswer::Confirm`] or cancelled.
    AgentSign {
        key_label: String,
        fingerprint: String,
        /// `ssh (pid 1234)` when the platform tells us who asked.
        process: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct Question {
    pub prompt: String,
    pub echo: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PromptAnswer {
    HostKey {
        decision: HostKeyDecision,
    },
    Secret {
        value: Zeroizing<String>,
        #[serde(default)]
        remember: bool,
    },
    Interactive {
        answers: Vec<Zeroizing<String>>,
    },
    /// Answer to [`PromptRequest::Password`]: log in with this keychain identity
    /// instead. `remember` makes it the saved host's identity once the login works.
    Identity {
        id: Uuid,
        #[serde(default)]
        remember: bool,
    },
    /// Plain yes (agent signature).
    Confirm,
    Cancel,
}

#[derive(Debug, Clone, Serialize)]
struct PromptClosed {
    id: Uuid,
    session_id: Uuid,
}

struct Waiter {
    session_id: Uuid,
    tx: oneshot::Sender<PromptAnswer>,
}

/// Registry of open prompts.
#[derive(Default)]
pub struct PromptBroker {
    waiting: Mutex<HashMap<Uuid, Waiter>>,
    /// Sessions connecting on their own (an automatic reconnect): they never
    /// show a prompt; asking one marks the session in `blocked` instead.
    unattended: Mutex<HashSet<Uuid>>,
    /// Unattended sessions that needed the user (a prompt, a sign-in).
    blocked: Mutex<HashSet<Uuid>>,
}

impl PromptBroker {
    /// Mark `session_id` as connecting with nobody watching (or not any more).
    pub fn set_unattended(&self, session_id: Uuid, on: bool) {
        let mut set = self.unattended.lock().expect("prompt registry poisoned");
        if on {
            set.insert(session_id);
        } else {
            set.remove(&session_id);
        }
    }

    /// Whether `session_id` connects with nobody watching.
    pub fn is_unattended(&self, session_id: Uuid) -> bool {
        self.unattended
            .lock()
            .expect("prompt registry poisoned")
            .contains(&session_id)
    }

    /// Note that an unattended session needed the user.
    pub fn block(&self, session_id: Uuid) {
        self.blocked
            .lock()
            .expect("prompt registry poisoned")
            .insert(session_id);
    }

    /// Whether the session needed the user since the last call; clears it.
    pub fn take_blocked(&self, session_id: Uuid) -> bool {
        self.blocked
            .lock()
            .expect("prompt registry poisoned")
            .remove(&session_id)
    }

    /// Show `request` for `session_id` and wait for the answer. `None` when
    /// the prompt was cancelled (session closed, UI dismissed it).
    pub async fn ask<R: Runtime>(
        &self,
        app: &AppHandle<R>,
        session_id: Uuid,
        target: String,
        request: PromptRequest,
    ) -> Option<PromptAnswer> {
        if self.is_unattended(session_id) {
            self.block(session_id);
            return None;
        }
        let id = Uuid::new_v4();
        let (tx, rx) = oneshot::channel();
        self.waiting
            .lock()
            .expect("prompt registry poisoned")
            .insert(id, Waiter { session_id, tx });
        let window = app
            .try_state::<crate::tab_windows::Windows>()
            .and_then(|w| w.owner(session_id))
            .unwrap_or_else(|| crate::tab_windows::MAIN.to_string());
        let prompt = Prompt {
            id,
            session_id,
            target,
            window,
            request,
        };
        if let Err(e) = app.emit(PROMPT_EVENT, &prompt) {
            tracing::warn!(error = %e, "failed to emit prompt");
            self.waiting
                .lock()
                .expect("prompt registry poisoned")
                .remove(&id);
            return None;
        }
        let answer = rx.await.ok();
        let _ = app.emit(PROMPT_CLOSED_EVENT, PromptClosed { id, session_id });
        match answer {
            Some(PromptAnswer::Cancel) | None => None,
            Some(a) => Some(a),
        }
    }

    /// Deliver the UI's answer. Unknown ids are ignored (prompt already gone).
    pub fn answer(&self, id: Uuid, answer: PromptAnswer) -> bool {
        let waiter = self
            .waiting
            .lock()
            .expect("prompt registry poisoned")
            .remove(&id);
        match waiter {
            Some(w) => w.tx.send(answer).is_ok(),
            None => false,
        }
    }

    /// Drop every prompt of a session (its connection attempt is over).
    pub fn cancel_session(&self, session_id: Uuid) {
        let mut waiting = self.waiting.lock().expect("prompt registry poisoned");
        waiting.retain(|_, w| w.session_id != session_id);
    }
}

/// [`HostKeyPrompt`] that forwards to the UI.
pub struct UiHostKeyPrompt<R: Runtime> {
    pub app: AppHandle<R>,
    pub session_id: Uuid,
    pub target: String,
}

impl<R: Runtime> HostKeyPrompt for UiHostKeyPrompt<R> {
    fn decide(
        &self,
        verdict: HostKeyVerdict,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send + '_>> {
        Box::pin(async move {
            let broker = self.app.state::<crate::state::AppState>();
            let answer = broker
                .prompts
                .ask(
                    &self.app,
                    self.session_id,
                    self.target.clone(),
                    PromptRequest::HostKey { verdict },
                )
                .await;
            match answer {
                Some(PromptAnswer::HostKey { decision }) => decision,
                _ => HostKeyDecision::Reject,
            }
        })
    }
}

/// [`InteractivePrompt`] that forwards keyboard-interactive rounds to the UI.
pub struct UiInteractivePrompt<R: Runtime> {
    pub app: AppHandle<R>,
    pub session_id: Uuid,
    pub target: String,
}

impl<R: Runtime> InteractivePrompt for UiInteractivePrompt<R> {
    fn respond(
        &self,
        name: String,
        instructions: String,
        prompts: Vec<InteractiveQuestion>,
    ) -> Pin<Box<dyn Future<Output = Option<Vec<String>>> + Send + '_>> {
        Box::pin(async move {
            let state = self.app.state::<crate::state::AppState>();
            let questions = prompts
                .into_iter()
                .map(|q| Question {
                    prompt: q.prompt,
                    echo: q.echo,
                })
                .collect();
            let answer = state
                .prompts
                .ask(
                    &self.app,
                    self.session_id,
                    self.target.clone(),
                    PromptRequest::Interactive {
                        name,
                        instructions,
                        questions,
                    },
                )
                .await;
            match answer {
                Some(PromptAnswer::Interactive { answers }) => {
                    Some(answers.into_iter().map(|a| a.to_string()).collect())
                }
                _ => None,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_answer_carries_the_id_and_defaults_remember_to_false() {
        let id = Uuid::new_v4();
        let answer: PromptAnswer =
            serde_json::from_str(&format!(r#"{{"kind":"identity","id":"{id}"}}"#)).unwrap();
        match answer {
            PromptAnswer::Identity { id: got, remember } => {
                assert_eq!(got, id);
                assert!(!remember);
            }
            other => panic!("unexpected answer {other:?}"),
        }
        let answer: PromptAnswer = serde_json::from_str(&format!(
            r#"{{"kind":"identity","id":"{id}","remember":true}}"#
        ))
        .unwrap();
        assert!(matches!(
            answer,
            PromptAnswer::Identity { remember: true, .. }
        ));
    }

    #[test]
    fn unattended_sessions_record_that_they_needed_the_user() {
        let broker = PromptBroker::default();
        let id = Uuid::new_v4();
        assert!(!broker.is_unattended(id));
        broker.set_unattended(id, true);
        assert!(broker.is_unattended(id));
        assert!(!broker.take_blocked(id));
        broker.block(id);
        assert!(broker.take_blocked(id));
        assert!(!broker.take_blocked(id), "taking clears it");
        broker.set_unattended(id, false);
        assert!(!broker.is_unattended(id));
    }
}
