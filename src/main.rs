fn main() {
    if let Err(error) = vps_forensic_mcp::interface::cli::run() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
