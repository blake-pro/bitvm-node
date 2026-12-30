fn isolate() -> bool {
    if std::env::var_os("STARK_FIXTURE").is_some() {
        return false;
    }
    let current = std::thread::current();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .env("BITCOIN_NETWORK", "regtest")
        .env("STARK_FIXTURE", "1")
        .env_remove("STARK_GC_DIR")
        .env_remove("STARK_GC_SOURCE_DIR")
        .env_remove("STARK_CIRCUIT_TAPE")
        .args(["--exact", current.name().unwrap()])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && stdout.contains("1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&child.stderr)
    );
    true
}
