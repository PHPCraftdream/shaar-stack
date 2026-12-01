#![forbid(unsafe_code)]

#[tokio::main]
async fn main() -> std::process::ExitCode {
    shaar_server::run(std::env::args_os().collect()).await
}
