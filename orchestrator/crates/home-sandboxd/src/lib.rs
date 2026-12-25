//! home-sandboxd: Home Sandbox v2 host daemon (Firecracker microVMs behind a generic sandbox HTTP API).

pub mod admission;
pub mod api;
pub mod auth;
pub mod autosize;
pub mod backend;
pub mod balloon;
pub mod base_build;
pub mod bases;
pub mod cgroup;
pub mod config;
pub mod confinement;
pub mod db;
pub mod endpoint;
pub mod files;
pub mod guest;
pub mod manager;
pub mod metrics;
pub mod net;
pub mod procs;
pub mod reconcile;
pub mod shutdown;
pub mod spawn;
pub mod storage;
pub mod trash;
pub mod upperfs;
pub mod vsock;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_atomic;
#[cfg(test)]
mod tests_autosize;
#[cfg(test)]
mod tests_base_build;
#[cfg(test)]
mod tests_bases;
#[cfg(test)]
mod tests_bulk_metrics;
#[cfg(test)]
mod tests_exit;
#[cfg(test)]
mod tests_files;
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
mod tests_procs;
#[cfg(test)]
mod tests_pty;
#[cfg(test)]
mod tests_shutdown;
#[cfg(test)]
mod tests_tokens;
