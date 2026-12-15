#![forbid(unsafe_code)]

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    shaar_server::run(std::env::args_os().collect()).await
}
