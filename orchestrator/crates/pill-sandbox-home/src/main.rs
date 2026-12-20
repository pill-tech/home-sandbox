//! pill-sandbox-home <command> [options] [-- <id> ...]: Home Sandbox as a Pill sandbox provider (see the library).

use std::io::IsTerminal;

fn main() {
    let env = pill_sandbox_home::Env::from_process();
    pill_sandbox_home::install_panic_hook(env.secrets());
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let stdin = std::io::stdin();
    let input: Option<Box<dyn std::io::Read + Send>> = if stdin.is_terminal() {
        None
    } else {
        Some(Box::new(stdin))
    };
    let (mut out, mut err) = (std::io::stdout().lock(), std::io::stderr().lock());
    let mut io = pill_sandbox_home::exec::Io {
        stdin: input,
        out: &mut out,
        err: &mut err,
        signals: true,
    };
    let code = pill_sandbox_home::main_with(&args, &env, &mut io);
    drop(io);
    drop(out);
    drop(err);
    std::process::exit(code)
}
