#![forbid(unsafe_code)]

#[tokio::main]
async fn main() -> std::process::ExitCode {
    shaar_client::run(std::env::args().collect()).await
}
