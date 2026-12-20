//! home-sandbox-http-bridge-proxy: the HTTP/1.1 allow-list bridge for Home Sandbox VMs (see the library docs). Run
//! by a systemd unit on the socket it passes (fd 3); with `--listen` (tests, ad-hoc use) it binds its own.

use sbx_http_bridge::{cli, NAME};

const USAGE: &str = "usage: home-sandbox-http-bridge-proxy --upstream A.B.C.D:PORT [--listen ADDR:PORT]
    [--profile inference (default) | --routes FILE.json] [--strip-header NAME]... [--error-prefix STR (http-bridge)]
    [--max-conns N (512)] [--max-conns-per-ip N (32)] [--max-body-bytes N (33554432)]
    [--header-timeout-s S (30)] [--connect-timeout-s S (10)] [--idle-timeout-s S (900)] [--drain-timeout-s S (30)]
    [--pool-max-idle N (64; 0 = no pool)] [--pool-idle-ttl-s S (30)]
    [--max-rps-per-ip N (50; 0 = no rate limit)] [--max-burst-per-ip N (100)]
Without --listen it serves the one AF_INET stream socket systemd passes (LISTEN_FDS=1, fd 3).
--upstream is a numeric IPv4 address and port (never a name: no DNS).
--routes FILE.json: {\"allow\": [{\"method\": \"GET\", \"path_exact\": \"/healthz\"},
    {\"method\": \"POST\", \"path_regex_model_action\": \"^/v1(beta)?/models/<model>:(generateContent|countTokens)$\"}],
    \"strip_headers\": [\"x-example\"]}; validated at startup (any error: the proxy does not start).";

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match cli::parse(&argv, true) {
        Ok(a) => a,
        Err(e) if e.is_empty() => {
            println!("{USAGE}");
            return;
        }
        Err(e) => {
            eprintln!("{NAME}: {e}\n{USAGE}");
            std::process::exit(2);
        }
    };
    std::process::exit(cli::run(args, USAGE));
}
