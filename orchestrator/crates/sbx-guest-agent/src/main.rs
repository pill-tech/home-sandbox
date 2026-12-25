//! sbx-guest-agent [--port 5252] [--unix PATH] [--sync-root /workspace] [--no-poweroff] [--oci-runtime-stdin]
//!
//! `--oci-runtime-stdin`: stdin is the base's `oci-runtime.json`, as PID 1 read it from the read-only base (see `init`);
//! without a usable one the agent does not start.
//!
//! Listens on AF_VSOCK VMADDR_CID_ANY:<port> (default 5252) inside a Firecracker microVM; `--unix PATH`
//! listens on a Unix socket instead (tests / development only).
//!
//! sbx-guest-agent build-oci --image REF [OPTIONS]    build an EROFS base from an OCI image (see `oci_build`)
//! sbx-init | sbx-guest-agent --init                  PID 1 of a base built that way (see `init`)

use sbx_guest_agent::oci_runtime::OciRuntime;
use sbx_guest_agent::{serve_conn, spawn_thread, AgentConfig};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

fn usage() -> ExitCode {
    eprintln!("usage: sbx-guest-agent [--port N] [--unix PATH] [--sync-root DIR] [--no-poweroff]");
    ExitCode::from(2)
}

fn vsock_listener(port: u32) -> io::Result<i32> {
    // SAFETY: plain socket syscalls; the address struct is fully initialised.
    unsafe {
        let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut addr: libc::sockaddr_vm = std::mem::zeroed();
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_port = port;
        addr.svm_cid = libc::VMADDR_CID_ANY;
        let len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
        if libc::bind(fd, &addr as *const _ as *const libc::sockaddr, len) < 0 || libc::listen(fd, 128) < 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        Ok(fd)
    }
}

/// Accept the next connection from the host. Only the host (`VMADDR_CID_HOST`, which Firecracker uses for every
/// connection it forwards from its Unix socket) may talk to the agent: any other peer (a process inside this guest
/// over vsock loopback, which could otherwise `ExecKill`/`ExecSignal` the host's execs, or an address that is not a
/// full `sockaddr_vm` at all) is logged and closed.
fn accept_vsock(lfd: i32) -> io::Result<UnixStream> {
    loop {
        // SAFETY: a zeroed sockaddr_vm is a valid out-parameter; accept4 writes at most `peer_len` bytes into it.
        let mut peer: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        let mut peer_len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
        // SAFETY: accept4 with a valid address buffer and length; the returned fd is owned below.
        let fd = unsafe {
            libc::accept4(
                lfd,
                &mut peer as *mut libc::sockaddr_vm as *mut libc::sockaddr,
                &mut peer_len,
                libc::SOCK_CLOEXEC,
            )
        };
        if fd >= 0 {
            // An allow-list: only a complete AF_VSOCK address naming the host passes. Anything else (another CID, a
            // short or odd address) is refused, and no field of an address the kernel did not fill is trusted.
            let host = peer_len as usize == std::mem::size_of::<libc::sockaddr_vm>()
                && peer.svm_family == libc::AF_VSOCK as libc::sa_family_t
                && peer.svm_cid == libc::VMADDR_CID_HOST;
            if !host {
                eprintln!("sbx-guest-agent: refused a vsock connection that is not from the host");
                // SAFETY: closing the fd accept4 just gave us, used nowhere else.
                unsafe { libc::close(fd) };
                continue;
            }
            // A connected AF_VSOCK stream socket behaves like any stream fd for read/write/dup.
            // SAFETY: a fresh fd from accept4, owned by the UnixStream from here on.
            return Ok(unsafe { UnixStream::from_raw_fd(fd) });
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// One thread per connection. When the guest cannot start one (EAGAIN: out of threads or memory), the connection is
/// dropped (the host sees it close) and the agent keeps serving: it never panics on it.
fn spawn_conn(s: UnixStream, cfg: &AgentConfig) {
    let cfg = cfg.clone();
    let _ = spawn_thread("conn", move || {
        if let Err(e) = serve_conn(s, &cfg) {
            eprintln!("sbx-guest-agent: connection: {e}");
        }
    });
}

/// The image metadata PID 1 left on stdin; then stdin is `/dev/null`, as for any daemon.
fn runtime_from_stdin() -> Result<OciRuntime, String> {
    let rt = OciRuntime::from_reader(io::stdin().lock())?;
    let null = std::fs::File::open("/dev/null").map_err(|e| format!("/dev/null: {e}"))?;
    // SAFETY: dup2 on valid fds.
    if unsafe { libc::dup2(null.as_raw_fd(), 0) } < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    Ok(rt)
}

fn main() -> ExitCode {
    let mut argv = std::env::args_os().map(|a| a.to_string_lossy().into_owned());
    let (argv0, first) = (argv.next(), argv.next());
    if sbx_guest_agent::init::wanted(argv0.as_deref(), first.as_deref()) {
        return ExitCode::from(sbx_guest_agent::init::main());
    }
    if first.as_deref() == Some("build-oci") {
        return ExitCode::from(sbx_guest_agent::oci_build::main(argv));
    }
    // PID 1 of an OCI base starts it through `/proc/self/exe`, and the kernel would call it `exe`.
    // SAFETY: PR_SET_NAME reads a NUL-terminated string of at most 16 bytes.
    unsafe { libc::prctl(libc::PR_SET_NAME, c"sbx-guest-agent".as_ptr()) };
    let mut port = sbx_proto::AGENT_PORT;
    let mut unix: Option<PathBuf> = None;
    let mut cfg = AgentConfig::default();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--port" => match args.next().and_then(|v| v.parse().ok()) {
                Some(p) => port = p,
                None => return usage(),
            },
            "--unix" => match args.next() {
                Some(p) => unix = Some(PathBuf::from(p)),
                None => return usage(),
            },
            "--sync-root" => match args.next() {
                Some(p) => cfg.sync_root = PathBuf::from(p),
                None => return usage(),
            },
            "--no-poweroff" => cfg.power_off = false,
            "--oci-runtime-stdin" => match runtime_from_stdin() {
                Ok(rt) => cfg.oci_runtime = Some(Arc::new(rt)),
                Err(e) => {
                    eprintln!("sbx-guest-agent: the image's runtime metadata: {e}");
                    return ExitCode::FAILURE;
                }
            },
            "--version" => {
                println!("sbx-guest-agent {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            _ => return usage(),
        }
    }
    if let Some(path) = unix {
        let _ = std::fs::remove_file(&path);
        let l = match UnixListener::bind(&path) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("sbx-guest-agent: bind {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        };
        eprintln!("sbx-guest-agent: listening on unix:{}", path.display());
        for s in l.incoming().flatten() {
            spawn_conn(s, &cfg);
        }
        return ExitCode::SUCCESS;
    }
    // P2-3: a freeze left behind by an agent that died inside its window is thawed before anything is served.
    let rw = sbx_guest_agent::snapshot::SnapshotConfig::default().rw_mount;
    match sbx_guest_agent::snapshot::thaw_inherited(&rw) {
        Ok(sbx_guest_agent::snapshot::InheritedFreeze::Thawed) => {
            eprintln!(
                "sbx-guest-agent: warning: {} was still frozen at startup: thawed",
                rw.display()
            )
        }
        Ok(sbx_guest_agent::snapshot::InheritedFreeze::NotFrozen) => {}
        Err(e) => eprintln!(
            "sbx-guest-agent: warning: FITHAW {} at startup: {e}",
            rw.display()
        ),
    }
    let lfd = match vsock_listener(port) {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("sbx-guest-agent: vsock listen :{port}: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!("sbx-guest-agent: listening on vsock:{port}");
    loop {
        match accept_vsock(lfd) {
            Ok(s) => spawn_conn(s, &cfg),
            Err(e) => {
                eprintln!("sbx-guest-agent: accept: {e}");
                thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
}
