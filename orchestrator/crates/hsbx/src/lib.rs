//! `hsbx`: the command-line client of home-sandboxd's HTTP API (docs/oss-phase2-spec.md §2.7): sandbox lifecycle,
//! streamed `exec`, an interactive PTY `shell`, `cp` both ways, exports, bases, warm bases, and `init` for a new host.
//!
//! Blocking I/O throughout (one request per connection, a `poll(2)` loop for WebSocket sessions): no async runtime and
//! no C dependency beyond libc. Exit codes: the command's own (`exec`, `run`, `shell`), else `0` ok, `1` general or
//! API error, `2` usage or configuration error, `3` daemon unreachable, `4` conflict or safety guard.

pub mod args;
pub mod cli;
pub mod config;
pub mod cp;
pub mod exec;
pub mod fail;
pub mod http;
pub mod init;
pub mod out;
pub mod term;
pub mod untar;
pub mod ws;
