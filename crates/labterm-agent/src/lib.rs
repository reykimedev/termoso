//! The Agent: a coding and operations assistant that works on one host through Labterm.
//!
//! This crate is the model loop without any I/O. It builds the Claude API request, puts the
//! streamed response back together, checks every tool call the model makes, decides with the
//! [`gate`] whether it runs, asks the user or is refused, and turns results into the next
//! request. The apps do the I/O: HTTPS to the API with the member's own key, and SFTP and exec
//! channels on the host's SSH connection.
//!
//! Design: issue #323. The loop runs inside Labterm, so the model can only do what Labterm lets
//! through; nothing is installed on the host.

pub mod claude_code;
pub mod format;
pub mod gate;
pub mod session;
pub mod stream;
pub mod tools;

pub use gate::{Answer, Decision};
pub use session::{Agent, Config, Host, Pending, Request, State, ToolResult, Turn};
pub use stream::{Assembler, Delta, Message, StreamError, Usage};
pub use tools::{Place, Plan};
