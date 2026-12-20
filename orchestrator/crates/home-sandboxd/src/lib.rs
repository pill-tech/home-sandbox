//! home-sandboxd: Home Sandbox v2 host daemon (Firecracker microVMs behind a generic sandbox HTTP API).

pub mod admission;
pub mod api;
pub mod auth;
pub mod autosize;
pub mod backend;
pub mod balloon;
pub mod bases;
pub mod config;
pub mod db;
pub mod endpoint;
pub mod manager;
pub mod net;
pub mod reconcile;
pub mod shutdown;
pub mod storage;
pub mod trash;
pub mod upperfs;
pub mod vsock;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_autosize;
#[cfg(test)]
mod tests_bases;
#[cfg(test)]
mod tests_isolate;
#[cfg(test)]
mod tests_openapi;
#[cfg(test)]
mod tests_p4;
#[cfg(test)]
mod tests_p5g;
#[cfg(test)]
mod tests_persist;
#[cfg(test)]
mod tests_pty;
#[cfg(test)]
mod tests_shutdown;
