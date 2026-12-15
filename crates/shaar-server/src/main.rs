#![forbid(unsafe_code)]

#[tokio::main(flavor = "current_thread", max_blocking_threads = 1)]
async fn main() -> std::process::ExitCode {
    shaar_server::run(std::env::args_os().collect()).await
}
