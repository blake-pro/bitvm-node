fn isolate() -> bool {
    if std::env::var_os("STARK_FIXTURE").is_some() {
        return false;
    }
    let dir = tempfile::tempdir().unwrap();
    let current = std::thread::current();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .env("BITCOIN_NETWORK", "regtest")
        .env("STARK_FIXTURE", "1")
        .env("STARK_GC_DIR", dir.path())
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
