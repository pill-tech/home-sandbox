//! `hsbx`: see the library's documentation (`src/lib.rs`) and `hsbx --help`.

fn main() {
    let argv: Result<Vec<String>, _> = std::env::args_os().skip(1).map(|a| a.into_string()).collect();
    let code = match argv {
        Ok(argv) => hsbx::cli::main(argv),
        Err(bad) => {
            let f = hsbx::fail::Fail::usage("bad_args", format!("{}: not UTF-8", bad.to_string_lossy()));
            hsbx::out::error(false, &f);
            f.exit
        }
    };
    std::process::exit(code);
}
