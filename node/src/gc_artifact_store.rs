//! Shared filesystem GC objects. A manifest is visible only after all three files sync.
//! The private WOTS journal lives in the operator's database, never under this root.
use anyhow::{Context, Result, ensure};
use bitvm_lib::stark_gc::{
    Digest, Graph,
    adapter::{self, Circuit, Operator, verify_object},
    input_scheme::Layout,
    publication::RevealCommitments,
    validity_proof::{Manifest, Object, sizes},
    wots_translation::ChunkKey,
};
use rayon::{ThreadPool, ThreadPoolBuilder};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

const OBJECTS: [&str; 3] = ["wots.bin", "translation.bin", "gates.bin"];

#[derive(Clone, Copy)]
pub struct Limits {
    pub disk_floor: u64,
    pub memory_bytes: u64,
    pub io_jobs: usize,
    pub cpu_threads: usize,
    pub safe_blocks: u32,
}
#[derive(Default)]
struct Usage {
    jobs: usize,
    memory: u64,
    disk: u64,
}
pub struct GcArtifactStore {
    root: PathBuf,
    limits: Limits,
    usage: Mutex<Usage>,
    pool: ThreadPool,
}
struct Reservation<'a> {
    store: &'a GcArtifactStore,
    disk: u64,
    memory: u64,
    _lock: File,
}
impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let mut usage = self.store.usage.lock().unwrap_or_else(|e| e.into_inner());
        usage.jobs -= 1;
        usage.disk -= self.disk;
        usage.memory -= self.memory;
    }
}

#[derive(Clone, Copy)]
pub enum Settlement {
    Take1,
    Take2,
    Disprove,
    AssertTimeout,
    Watchtower,
    Guardian,
}

/// Supply the latest reconciled chain state, never a local artifact age.
pub struct Retention {
    pub terminal: Option<(Settlement, u32)>,
    pub tip: u32,
    pub challenge_until: u32,
    pub settled: bool,
    pub recovery_pending: bool,
}

fn open_files(dir: &Path) -> Result<[File; 3]> {
    let [a, b, c] = OBJECTS.map(|name| File::open(dir.join(name)));
    Ok([a?, b?, c?])
}

impl GcArtifactStore {
    /// One store per node shares the CPU pool and admission budget across graphs.
    pub fn new(root: PathBuf, limits: Limits) -> Result<Self> {
        ensure!(
            limits.io_jobs > 0
                && limits.cpu_threads > 0
                && limits.memory_bytes > 0
                && limits.safe_blocks > 0,
            "invalid GC quota"
        );
        fs::create_dir_all(&root)?;
        let pool = ThreadPoolBuilder::new().num_threads(limits.cpu_threads).build()?;
        Ok(Self { root, limits, pool, usage: Mutex::default() })
    }

    /// Reserve space including temporary overhead and keep cleanup out of this graph.
    fn reserve(&self, g: &Graph, disk: u64, memory: u64) -> Result<Reservation<'_>> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.root.join(format!("{}.lock", g.id())))?;
        lock.try_lock().map_err(|error| {
            crate::error::SpecialError::BackendLag(format!("GC graph busy: {error}"))
        })?;
        let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        if usage.jobs >= self.limits.io_jobs || self.limits.memory_bytes - usage.memory < memory {
            anyhow::bail!(crate::error::SpecialError::BackendLag(
                "GC resource quota exhausted".to_string()
            ));
        }
        usage.jobs += 1;
        usage.memory += memory;
        drop(usage);
        let mut guard = Reservation { store: self, disk: 0, memory, _lock: lock };
        self.reserve_disk(g, &mut guard, disk)?;
        Ok(guard)
    }

    /// Charge only the remaining download once the graph lock protects partial files.
    fn reserve_disk(&self, g: &Graph, guard: &mut Reservation<'_>, disk: u64) -> Result<()> {
        if disk == 0 {
            return Ok(());
        }
        let stats = rustix::fs::statvfs(&self.root)?;
        let available = stats.f_bavail.saturating_mul(stats.f_frsize);
        let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        let disk = disk.saturating_add(disk / 5);
        if available.saturating_sub(self.limits.disk_floor).saturating_sub(usage.disk) < disk {
            tracing::warn!(graph=%g.id(),available,disk,"GC disk quota exceeded");
            anyhow::bail!(crate::error::SpecialError::BackendLag(
                "GC disk quota exceeded".to_string()
            ));
        }
        usage.disk += disk;
        guard.disk += disk;
        Ok(())
    }

    /// Keep partial downloads invisible and scoped to their immutable transcript.
    fn stage(&self, graph: &Graph, tag: &str) -> Result<PathBuf> {
        let dir = self.root.join(graph.id().to_string());
        fs::create_dir_all(&dir)?;
        ensure!(!dir.symlink_metadata()?.is_symlink(), "invalid graph directory");
        File::open(&self.root)?.sync_all()?;
        let stage = dir.join(format!(".partial-{tag}"));
        fs::create_dir_all(&stage)?;
        ensure!(!stage.symlink_metadata()?.is_symlink(), "invalid staging directory");
        Ok(stage)
    }

    /// Keep the local descriptor and the agreed transcript in sync across restarts.
    fn open_manifest_dir(&self, manifest: &Manifest) -> Result<PathBuf> {
        let dir = self.root.join(manifest.prefix());
        let mut json = Vec::new();
        File::open(dir.join("manifest.json"))?.take(8193).read_to_end(&mut json)?;
        ensure!(
            json.len() <= 8192 && serde_json::from_slice::<Manifest>(&json)? == *manifest,
            "wrong GC manifest"
        );
        Ok(dir)
    }

    fn open_manifest(&self, manifest: &Manifest) -> Result<[File; 3]> {
        let dir = self.open_manifest_dir(manifest)?;
        open_files(&dir)
    }

    fn validate_files(&self, manifest: &Manifest) -> Result<()> {
        let mut files = self.open_manifest(manifest)?;
        for (file, obj) in files.iter_mut().zip(manifest.statement.objects) {
            verify_object(file, obj)?;
        }
        Ok(())
    }

    /// A directory rename publishes all files together. Never replace an existing setup.
    fn publish(&self, stage: &Path, manifest: &Manifest) -> Result<()> {
        let dst = self.root.join(manifest.prefix());
        if dst.exists() {
            self.validate_files(manifest)?;
            fs::remove_dir_all(stage)?;
            return Ok(());
        }
        for (mut f, obj) in open_files(stage)?.into_iter().zip(manifest.statement.objects) {
            f.sync_all()?;
            verify_object(&mut f, obj)?;
        }
        let mut json = File::create(stage.join("manifest.json"))?;
        json.write_all(&serde_json::to_vec(manifest)?)?;
        json.sync_all()?;
        File::open(stage)?.sync_all()?;
        fs::rename(stage, &dst)?;
        File::open(dst.parent().context("missing GC directory")?)?.sync_all()?;
        Ok(())
    }

    /// Generate locally with a bounded worker pool and no serialized operator state.
    pub fn generate(&self, g: &Graph, circuit: &Circuit, master: &Digest) -> Result<Manifest> {
        let network = crate::env::stark_network()?;
        let operator = Operator::derive(Some(&network), g, master)?;
        let _guard =
            self.reserve(g, sizes(circuit.layout()).iter().sum(), circuit.working_bytes())?;
        let stage = self.stage(g, "operator")?;
        let [a, b, c] = OBJECTS.map(|name| File::create(stage.join(name)));
        let writers = [a?, b?, c?];
        let manifest = self.pool.install(|| operator.setup(Some(&network), circuit, writers))?;
        self.publish(&stage, &manifest)?;
        Ok(manifest)
    }

    /// Receive from a seekable shared path or range reader, resuming each validated prefix.
    pub fn receive<R: Read + Seek>(
        &self,
        g: &Graph,
        layout: Layout,
        m: &Manifest,
        sources: [R; 3],
    ) -> Result<()> {
        m.check(Some(&crate::env::stark_network()?), g, layout)?;
        let dst = self.root.join(m.prefix());
        let mut guard = self.reserve(g, 0, 2 << 20)?;
        if dst.exists() {
            return self.validate_files(m);
        }
        let stage = self.stage(g, &hex::encode(m.commitment))?;
        let mut remaining = 0;
        for (name, size) in OBJECTS.into_iter().zip(sizes(layout)) {
            let path = stage.join(name);
            let offset = if path.try_exists()? {
                let meta = path.symlink_metadata()?;
                ensure!(meta.is_file(), "invalid partial GC file");
                meta.len()
            } else {
                0
            };
            remaining += size.saturating_sub(offset);
        }
        self.reserve_disk(g, &mut guard, remaining)?;
        for ((source, name), obj) in sources.into_iter().zip(OBJECTS).zip(m.statement.objects) {
            resume(source, &stage.join(name), obj)?;
        }
        self.publish(&stage, m)
    }

    /// Hold the graph lock across both acceptance and any optional dispute evaluation.
    pub fn verify(
        &self,
        g: &Graph,
        circuit: &Circuit,
        m: &Manifest,
        agreed: Digest,
        lock: [u8; 20],
        stacks: Option<&[Vec<Vec<u8>>]>,
    ) -> Result<Option<[u8; 16]>> {
        self.with_accepted(g, circuit, m, agreed, lock, |accepted| match stacks {
            Some(items) => accepted.evaluate(items),
            None => Ok(None),
        })
    }

    fn with_accepted<T: Send>(
        &self,
        g: &Graph,
        circuit: &Circuit,
        m: &Manifest,
        agreed: Digest,
        lock: [u8; 20],
        run: impl FnOnce(adapter::Accepted<'_, File>) -> Result<T> + Send,
    ) -> Result<T> {
        let network = crate::env::stark_network()?;
        m.check(Some(&network), g, circuit.layout())?;
        let _guard = self.reserve(g, 0, circuit.working_bytes())?;
        let files = self.open_manifest(m)?;
        self.pool.install(|| {
            let accepted = adapter::accept(Some(&network), g, circuit, m, agreed, lock, files)?;
            run(accepted)
        })
    }

    /// True when `manifest.json` and `wots.bin` remain locally after table reclamation.
    pub fn tables_reclaimed(&self, manifest: &Manifest) -> Result<bool> {
        let dir = self.root.join(manifest.prefix());
        Ok(dir.join("manifest.json").try_exists()?
            && dir.join(OBJECTS[0]).try_exists()?
            && !dir.join(OBJECTS[1]).try_exists()?
            && !dir.join(OBJECTS[2]).try_exists()?)
    }

    /// Reconstruct the public commitments even after GC table cleanup.
    pub fn reveal_commitments(
        &self,
        g: &Graph,
        circuit: &Circuit,
        m: &Manifest,
    ) -> Result<RevealCommitments> {
        RevealCommitments::from_keys(m, &self.read_keys(g, circuit, m)?)
    }

    fn read_keys(&self, g: &Graph, circuit: &Circuit, m: &Manifest) -> Result<Vec<ChunkKey>> {
        let network = crate::env::stark_network()?;
        m.check(Some(&network), g, circuit.layout())?;
        ensure!(g.circuit() == circuit.id(), "GC agreement mismatch");
        let _guard = self.reserve(g, 0, sizes(circuit.layout())[0].max(1 << 20))?;
        let dir = self.open_manifest_dir(m)?;
        let mut file = File::open(dir.join(OBJECTS[0]))?;
        verify_object(&mut file, m.statement.objects[0])?;
        let mut reader = std::io::BufReader::new(file);
        let mut keys = vec![
            [[0u8; 20]; bitvm_lib::stark_gc::wots_translation::CHAINS];
            circuit.layout().chunks()
        ];
        for key in &mut keys {
            reader.read_exact(key.as_flattened_mut())?;
        }
        Ok(keys)
    }

    pub(crate) fn has_tables(&self, id: uuid::Uuid) -> Result<bool> {
        let dir = self.root.join(id.to_string());
        if !dir.try_exists()? {
            return Ok(false);
        }
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.join(OBJECTS[1]).try_exists()? || path.join(OBJECTS[2]).try_exists()? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Remove only public files after settlement finality and all dispute windows.
    pub fn reclaim(&self, manifest: &Manifest, state: Retention) -> Result<bool> {
        let g = &manifest.statement.graph;
        g.validate(Some(&crate::env::stark_network()?))?;
        let _guard = self.reserve(g, 0, 0)?;
        let Some((_, height)) = state.terminal else { return Ok(false) };
        if !state.settled
            || state.recovery_pending
            || state.tip <= state.challenge_until
            || state.tip.saturating_sub(height) < self.limits.safe_blocks
        {
            return Ok(false);
        }
        // Historical graph reconstruction still needs the public keys.
        let dir = self.root.join(manifest.prefix());
        let mut changed = false;
        for name in &OBJECTS[1..] {
            match fs::remove_file(dir.join(name)) {
                Ok(()) => changed = true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        if changed {
            File::open(dir)?.sync_all()?;
        }
        Ok(changed)
    }
}

/// Reuse a partial file after a transport interruption. A failed final hash resets it.
fn resume(mut source: impl Read + Seek, path: &Path, obj: Object) -> Result<()> {
    let mut file =
        OpenOptions::new().create(true).truncate(false).read(true).write(true).open(path)?;
    ensure!(source.seek(SeekFrom::End(0))? == obj.bytes, "unexpected source length");
    let offset = file.seek(SeekFrom::End(0))?;
    if offset > obj.bytes {
        file.set_len(0)?;
        anyhow::bail!("invalid partial GC object")
    }
    source.seek(SeekFrom::Start(offset))?;
    let n = std::io::copy(&mut source.take(obj.bytes - offset), &mut file)?;
    file.sync_all()?;
    ensure!(offset + n == obj.bytes, "interrupted GC transfer");
    if let Err(e) = verify_object(&mut file, obj) {
        file.set_len(0)?;
        file.sync_all()?;
        return Err(e);
    }
    Ok(())
}

/// Classify non-transient manifest/artifact verification failures as permanent graph rejections.
fn map_artifact_rejection(error: anyhow::Error) -> anyhow::Error {
    if error.chain().any(|cause| cause.downcast_ref::<crate::error::SpecialError>().is_some()) {
        return error;
    }
    if crate::error::classify_failure(&error) == crate::error::FailureClass::Transient {
        return error;
    }
    crate::error::SpecialError::InvalidGraph(format!("invalid STARK GC artifact: {error:#}")).into()
}

fn resolve_source_dir(root: &Path, candidate: Option<&str>) -> Result<Option<PathBuf>> {
    let Some(candidate) = candidate.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let candidate = PathBuf::from(candidate);
    let same = match (fs::canonicalize(root), fs::canonicalize(&candidate)) {
        (Ok(a), Ok(b)) => a == b,
        _ => root == candidate,
    };
    ensure!(
        !same,
        "STARK_GC_SOURCE_DIR ({}) must differ from STARK_GC_DIR ({}) so local artifacts stay isolated",
        candidate.display(),
        root.display()
    );
    Ok(Some(candidate))
}

/// Roles consuming GC artifacts pin the circuit locally.
pub struct StarkRuntime {
    pub circuit: Circuit,
    pub store: GcArtifactStore,
    source_dir: Option<PathBuf>,
}

impl StarkRuntime {
    pub fn get() -> Result<&'static Self> {
        static RUNTIME: std::sync::OnceLock<Result<StarkRuntime, String>> =
            std::sync::OnceLock::new();
        crate::env::stark_network()?;
        RUNTIME
            .get_or_init(|| Self::load().map_err(|e| format!("{e:#}")))
            .as_ref()
            .map_err(|e| anyhow::anyhow!("{e}"))
    }

    fn load() -> Result<Self> {
        let tape = std::env::var("STARK_CIRCUIT_TAPE").context("missing STARK_CIRCUIT_TAPE")?;
        let circuit = Circuit::from_local_tape(&fs::read(tape)?)?;
        bitvm_lib::stark_gc::publication::kickoff_budget(circuit.layout(), 1)?;
        let root = std::env::var("STARK_GC_DIR").context("missing STARK_GC_DIR")?;
        ensure!(!root.trim().is_empty(), "empty STARK_GC_DIR");
        let root_path = PathBuf::from(&root);
        let store = GcArtifactStore::new(
            root_path.clone(),
            Limits {
                disk_floor: 2 << 30,
                memory_bytes: std::env::var("STARK_GC_MEMORY_BYTES")
                    .map_or(Ok(16u64 << 30), |v| v.parse())?,
                io_jobs: 1,
                cpu_threads: std::thread::available_parallelism()?.get(),
                safe_blocks: crate::env::get_btc_block_confirms(crate::env::get_network()).max(1),
            },
        )?;
        let raw_source_dir = std::env::var("STARK_GC_SOURCE_DIR").ok();
        let source_dir = resolve_source_dir(&root_path, raw_source_dir.as_deref())?;
        Ok(Self { circuit, store, source_dir })
    }

    fn setup_graph(&self, params: &bitvm_lib::types::BitvmGcGraphParameters) -> Result<Graph> {
        let network = crate::env::stark_network()?;
        let check = || -> Result<Graph> {
            crate::env::validate_stark_graph(params)?;
            let m = &params.gc_manifest;
            let graph = Graph::new(
                Some(&network),
                params.network(),
                params.graph_id,
                params.operator_pubkey,
                self.circuit.id(),
            )?;
            m.check(Some(&network), &graph, self.circuit.layout())?;
            Ok(graph)
        };
        check().map_err(map_artifact_rejection)
    }

    fn maybe_receive(&self, graph: &Graph, manifest: &Manifest) -> Result<()> {
        let Some(source_root) = &self.source_dir else {
            return Ok(());
        };
        if self.store.root.join(manifest.prefix()).exists() {
            return Ok(());
        }
        let files = open_files(&source_root.join(manifest.prefix()))?;
        self.store.receive(graph, self.circuit.layout(), manifest, files)
    }

    fn verify_graph(
        &self,
        params: &bitvm_lib::types::BitvmGcGraphParameters,
        stacks: Option<&[Vec<Vec<u8>>]>,
    ) -> Result<Option<[u8; 16]>> {
        let graph = self.setup_graph(params)?;
        let m = &params.gc_manifest;
        self.maybe_receive(&graph, m)?;
        self.store.with_accepted(
            &graph,
            &self.circuit,
            m,
            m.commitment,
            m.statement.reject_hash,
            |accepted| {
                ensure!(
                    accepted.reveal_commitments()? == params.reveal_commitments,
                    "Reveal commitments disagree with WOTS object"
                );
                match stacks {
                    Some(items) => accepted.evaluate(items),
                    None => Ok(None),
                }
            },
        )
    }

    pub fn tables_reclaimed(
        &self,
        params: &bitvm_lib::types::BitvmGcGraphParameters,
    ) -> Result<bool> {
        let _graph = self.setup_graph(params)?;
        self.store.tables_reclaimed(&params.gc_manifest)
    }

    pub fn check_keys_only(&self, params: &bitvm_lib::types::BitvmGcGraphParameters) -> Result<()> {
        let graph = self.setup_graph(params)?;
        let m = &params.gc_manifest;
        let expected = self
            .store
            .reveal_commitments(&graph, &self.circuit, m)
            .map_err(map_artifact_rejection)?;
        ensure!(
            expected == params.reveal_commitments,
            crate::error::SpecialError::InvalidGraph(
                "Reveal commitments disagree with WOTS object".into()
            )
        );
        Ok(())
    }

    pub async fn prepare_reveals(
        &'static self,
        mut graph: bitvm_lib::types::BitvmGcGraph,
    ) -> Result<bitvm_lib::types::BitvmGcGraph> {
        tokio::task::spawn_blocking(move || {
            let setup = self.setup_graph(&graph.parameters)?;
            let keys =
                self.store.read_keys(&setup, &self.circuit, &graph.parameters.gc_manifest)?;
            graph.publication.attach_reveal_keys(&setup, &keys)?;
            Ok(graph)
        })
        .await?
    }

    pub async fn check_async(
        &'static self,
        params: bitvm_lib::types::BitvmGcGraphParameters,
    ) -> Result<()> {
        tokio::task::spawn_blocking(move || {
            self.verify_graph(&params, None).map(|_| ()).map_err(map_artifact_rejection)
        })
        .await?
    }

    pub async fn check_keys_async(
        &'static self,
        params: bitvm_lib::types::BitvmGcGraphParameters,
    ) -> Result<()> {
        tokio::task::spawn_blocking(move || self.check_keys_only(&params)).await?
    }

    pub async fn verify_async(
        &'static self,
        params: bitvm_lib::types::BitvmGcGraphParameters,
        stacks: Vec<Vec<Vec<u8>>>,
    ) -> Result<Option<[u8; 16]>> {
        tokio::task::spawn_blocking(move || self.verify_graph(&params, Some(&stacks))).await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        Network, PublicKey,
        secp256k1::{Secp256k1, SecretKey},
    };
    use std::io::Cursor;
    use uuid::Uuid;

    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../crates/bitvm-gc/tests/fixtures/admission.rs"
    ));

    fn limits() -> Limits {
        Limits {
            disk_floor: 0,
            memory_bytes: 256 << 20,
            io_jobs: 1,
            cpu_threads: 2,
            safe_blocks: 6,
        }
    }
    fn graph(id: u128, circuit: Digest) -> Graph {
        let key = |x| {
            PublicKey::new(SecretKey::from_slice(&[x; 32]).unwrap().public_key(&Secp256k1::new()))
        };
        Graph::new(Some("regtest"), Network::Regtest, Uuid::from_u128(id), key(1), circuit).unwrap()
    }
    #[test]
    fn capacity_busy_and_corrupt_partial() {
        let dir = tempfile::tempdir().unwrap();
        let store = GcArtifactStore::new(dir.path().into(), limits()).unwrap();
        let g = graph(1, [7; 32]);
        let other = graph(2, [8; 32]);
        let guard = store.reserve(&g, 1, 1).unwrap();
        assert!(store.reserve(&g, 0, 0).is_err());
        assert!(store.reserve(&other, 0, 0).is_err());
        drop(guard);
        assert!(store.reserve(&g, u64::MAX, 1).is_err());
        assert!(store.reserve(&g, 1, u64::MAX).is_err());
        let path = dir.path().join("interrupted");
        let data = b"operator public artifact";
        let obj = Object { bytes: data.len() as u64, hash: *blake3::hash(data).as_bytes() };
        fs::write(&path, &data[..6]).unwrap();
        let mut suffix_only = data.to_vec();
        suffix_only[..6].fill(0);
        resume(Cursor::new(suffix_only), &path, obj).unwrap();
        assert_eq!(fs::read(&path).unwrap(), data);
        fs::write(&path, b"bad prefix").unwrap();
        assert!(resume(Cursor::new(data), &path, obj).is_err());
        assert_eq!(fs::metadata(path).unwrap().len(), 0);
    }

    #[test]
    fn lifecycle() {
        let Ok(stage) = std::env::var("STARK_GC_TEST_CHILD") else {
            let dir = tempfile::tempdir().unwrap();
            for stage in ["freeze", "sign", "partial", "reorg"] {
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .env("BITCOIN_NETWORK", "regtest")
                    .env("STARK_GC_TEST_CHILD", stage)
                    .env("STARK_GC_TEST_DIR", dir.path())
                    .args(["--exact", "gc_artifact_store::tests::lifecycle", "--nocapture"])
                    .status()
                    .unwrap();
                // Abrupt exits exercise WAL recovery without running cleanup handlers.
                assert_eq!(status.code(), Some(if stage == "reorg" { 0 } else { 42 }), "{stage}");
            }
            return;
        };
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(
            async {
                use crate::utils::{AssertFreeze, StarkSigning};
                use bitcoin::{OutPoint, Txid, hashes::Hash};
                let dir = PathBuf::from(std::env::var_os("STARK_GC_TEST_DIR").unwrap());
                let sender = GcArtifactStore::new(dir.join("public"), limits()).unwrap();
                let receiver = GcArtifactStore::new(dir.join("receiver"), limits()).unwrap();
                let public = [5; 96];
                let tape = bitvm_lib::stark_gc::sample_tape(&public, true);
                let circuit = Circuit::from_local_tape(&tape).unwrap();
                let g = graph(9, circuit.id());
                let master = [7; 32];
                let m = sender.generate(&g, &circuit, &master).unwrap();
                assert_eq!(m, sender.generate(&g, &circuit, &master).unwrap());
                let source = sender.root.join(m.prefix());
                for _ in 0..2 {
                    receiver
                        .receive(&g, circuit.layout(), &m, open_files(&source).unwrap())
                        .unwrap();
                }
                let lock = m.statement.reject_hash;
                receiver.verify(&g, &circuit, &m, m.commitment, lock, None).unwrap();
                assert!(receiver.verify(&g, &circuit, &m, [0; 32], lock, None).is_err());
                let db = store::create_local_db(&format!(
                    "sqlite:{}?mode=rwc",
                    dir.join("private.db").display()
                ))
                .await;
                let signer =
                    StarkSigning::new(&db, &sender, &g, &circuit, &m, m.commitment, lock).unwrap();
                let (key, _) = bitvm_lib::operator::generate_commit_pubin_wots_key("test");
                let output = OutPoint::new(Txid::all_zeros(), 0);
                let (first, retry) = tokio::join!(
                    signer.commit_pubin(&key, &public, output),
                    signer.commit_pubin(&key, &public, output)
                );
                let commit = first.unwrap();
                assert_eq!(commit, retry.unwrap());
                let original = signer.pending(commit, &Default::default()).await.unwrap();
                assert_eq!(original.len(), 1);
                assert!(signer.pending(commit, &[output].into()).await.unwrap().is_empty());
                assert!(signer.pending(commit, &Default::default()).await.unwrap() == original);
                assert!(signer.commit_pubin(&key, &[6; 96], output).await.is_err());
                let points = [1, 2].map(|vout| OutPoint::new(Txid::all_zeros(), vout));
                let input = |proof| AssertFreeze {
                    proof,
                    tape: &tape,
                    public: &public,
                    outpoints: &points,
                };
                let wrong_public = [6; 96];
                let wrong_tape = bitvm_lib::stark_gc::sample_tape(&wrong_public, true);
                let wrong = AssertFreeze {
                    proof: b"other",
                    tape: &wrong_tape,
                    public: &wrong_public,
                    outpoints: &points,
                };
                assert!(signer.freeze_assert(wrong).await.is_err());
                if stage == "freeze" {
                    let scope = signer.freeze_assert(input(b"proof one")).await.unwrap();
                    assert!(signer.pending(scope, &Default::default()).await.is_err());
                    std::process::exit(42);
                }
                let scope = signer.sign_assert(&master).await.unwrap();
                if stage == "sign" {
                    std::process::exit(42);
                }
                assert!(signer.freeze_assert(input(b"new proof")).await.is_err());
                let pending = signer.pending(scope, &Default::default()).await.unwrap();
                let stacks: Vec<Vec<Vec<u8>>> =
                    pending.iter().map(|s| bincode::deserialize(&s.witness).unwrap()).collect();
                let snapshot = dir.join("witnesses");
                if stage == "partial" {
                    fs::write(snapshot, bincode::serialize(&stacks).unwrap()).unwrap();
                    let missing = signer.pending(scope, &[points[0]].into()).await.unwrap();
                    assert!(missing == pending[1..]);
                    std::process::exit(42);
                }
                assert_eq!(fs::read(snapshot).unwrap(), bincode::serialize(&stacks).unwrap());
                assert!(
                    receiver
                        .verify(&g, &circuit, &m, m.commitment, lock, Some(&stacks))
                        .unwrap()
                        .is_none()
                );
                assert!(signer.pending(scope, &points.into()).await.unwrap().is_empty());
                assert!(signer.pending(scope, &Default::default()).await.unwrap() == pending);
                let retention = |tip, recovery_pending| Retention {
                    terminal: Some((Settlement::Take2, 100)),
                    tip,
                    challenge_until: 107,
                    settled: true,
                    recovery_pending,
                };
                // Elapsed blocks alone cannot settle a challenge awaiting Funding.
                let waiting = Retention { terminal: None, ..retention(10_000, false) };
                assert!(!sender.reclaim(&m, waiting).unwrap());
                assert!(source.exists());
                assert!(!sender.reclaim(&m, retention(107, false)).unwrap());
                assert!(!sender.reclaim(&m, retention(108, true)).unwrap());
                let guard = sender.reserve(&g, 0, 0).unwrap();
                assert!(sender.reclaim(&m, retention(108, false)).is_err());
                drop(guard);
                assert!(sender.reclaim(&m, retention(108, false)).unwrap());
                assert!(source.exists());
                assert!(sender.root.join(m.prefix()).join("wots.bin").exists());
                assert!(!sender.reclaim(&m, retention(108, false)).unwrap());
                assert!(signer.freeze_assert(input(b"new proof")).await.is_err());
                assert!(signer.pending(scope, &Default::default()).await.is_err());
                assert!(db.frozen_wots(scope).await.unwrap().ready);
                let json = receiver.root.join(m.prefix()).join("manifest.json");
                fs::write(&json, b"{}").unwrap();
                assert!(receiver.verify(&g, &circuit, &m, m.commitment, lock, None).is_err());
                fs::write(json, serde_json::to_vec(&m).unwrap()).unwrap();
                fs::write(receiver.root.join(m.prefix()).join(OBJECTS[2]), b"torn").unwrap();
                assert!(receiver.verify(&g, &circuit, &m, m.commitment, lock, None).is_err());
            },
        )
    }

    #[test]
    fn independent_challengers_recover_the_same_rejection_from_public_artifacts() {
        if crate::env::rerun_on_regtest() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let sender = GcArtifactStore::new(dir.path().join("operator"), limits()).unwrap();
        let public = [9; 96];
        let tape = bitvm_lib::stark_gc::sample_tape(&public, true);
        let circuit = Circuit::from_local_tape(&tape).unwrap();
        let g = graph(42, circuit.id());
        let master = [3; 32];
        let m = sender.generate(&g, &circuit, &master).unwrap();
        let invalid = bitvm_lib::stark_gc::sample_tape(&public, false);
        let assignment = circuit.encode(&invalid, &public).unwrap();
        let stacks = adapter::Operator::derive(Some("regtest"), &g, &master)
            .unwrap()
            .sign_frozen(Some("regtest"), &m, &public, &assignment)
            .unwrap();

        let mut params = admission_parameters(Network::Regtest);
        params.graph_id = g.id();
        params.operator_pubkey = g.operator();
        params.gc_manifest = m.clone();
        params.reveal_commitments = sender.reveal_commitments(&g, &circuit, &m).unwrap();

        let labels = ["first", "second"].map(|name| {
            let runtime = StarkRuntime {
                circuit: Circuit::from_local_tape(&tape).unwrap(),
                store: GcArtifactStore::new(dir.path().join(name), limits()).unwrap(),
                source_dir: Some(sender.root.clone()),
            };
            let mut bad = params.clone();
            bad.reveal_commitments.first[0][0][0] ^= 1;
            assert!(
                runtime
                    .verify_graph(&bad, None)
                    .unwrap_err()
                    .to_string()
                    .contains("Reveal commitments")
            );
            runtime
                .verify_graph(&params, Some(&stacks))
                .unwrap()
                .expect("invalid assertion must reveal a reject label")
        });
        assert_eq!(labels[0], labels[1]);
    }

    #[test]
    fn error_classification_reclaimed_keys_and_source_receive() {
        if crate::env::rerun_on_regtest() {
            return;
        }
        use crate::error::{FailureClass, SpecialError, classify_failure};

        let dir = tempfile::tempdir().unwrap();
        let sender = GcArtifactStore::new(dir.path().join("sender"), limits()).unwrap();
        let receiver = GcArtifactStore::new(dir.path().join("receiver"), limits()).unwrap();
        let public = [9; 96];
        let tape = bitvm_lib::stark_gc::sample_tape(&public, true);
        let circuit = Circuit::from_local_tape(&tape).unwrap();
        let g = graph(42, circuit.id());
        let master = [3; 32];
        let m = sender.generate(&g, &circuit, &master).unwrap();

        // Contention and quota exhaustion classify as Transient (BackendLag), not Permanent.
        let guard = sender.reserve(&g, 0, 0).unwrap();
        let busy = sender.reserve(&g, 0, 0).err().unwrap();
        assert_eq!(classify_failure(&busy), FailureClass::Transient);
        drop(guard);
        let oom = sender.reserve(&g, 0, u64::MAX).err().unwrap();
        assert_eq!(classify_failure(&oom), FailureClass::Transient);

        // Non-transient manifest/artifact verification failures map to Permanent InvalidGraph.
        let missing = map_artifact_rejection(
            receiver
                .verify(&g, &circuit, &m, m.commitment, m.statement.reject_hash, None)
                .unwrap_err(),
        );
        assert!(matches!(classify_failure(&missing), FailureClass::Permanent(_)));
        assert!(missing.downcast_ref::<SpecialError>().is_some());

        // Out-of-band source directory triggers GcArtifactStore::receive() into the local store.
        let runtime = StarkRuntime {
            circuit,
            store: receiver,
            source_dir: resolve_source_dir(
                &dir.path().join("receiver"),
                dir.path().join("sender").to_str(),
            )
            .unwrap(),
        };
        assert!(runtime.source_dir.is_some());
        assert!(resolve_source_dir(&dir.path().join("sender"), None).unwrap().is_none());
        assert!(
            resolve_source_dir(&dir.path().join("sender"), dir.path().join("sender").to_str())
                .is_err()
        );
        #[cfg(unix)]
        {
            let link = dir.path().join("sender-link");
            std::os::unix::fs::symlink(dir.path().join("sender"), &link).unwrap();
            assert!(
                resolve_source_dir(&dir.path().join("sender"), link.to_str())
                    .unwrap_err()
                    .to_string()
                    .contains("STARK_GC_SOURCE_DIR")
            );
        }
        runtime.maybe_receive(&g, &m).unwrap();
        runtime
            .store
            .verify(&g, &runtime.circuit, &m, m.commitment, m.statement.reject_hash, None)
            .unwrap();
        assert!(!runtime.store.tables_reclaimed(&m).unwrap());

        // Disconnecting the source directory and restarting with only the private store
        // keeps dispute evaluation working.
        let invalid = bitvm_lib::stark_gc::sample_tape(&public, false);
        let assignment = runtime.circuit.encode(&invalid, &public).unwrap();
        let stacks = adapter::Operator::derive(Some("regtest"), &g, &master)
            .unwrap()
            .sign_frozen(Some("regtest"), &m, &public, &assignment)
            .unwrap();
        let mut params = admission_parameters(Network::Regtest);
        params.graph_id = g.id();
        params.operator_pubkey = g.operator();
        params.gc_manifest = m.clone();
        params.reveal_commitments = sender.reveal_commitments(&g, &runtime.circuit, &m).unwrap();
        fs::remove_dir_all(&sender.root).unwrap();
        let restarted = StarkRuntime {
            circuit: Circuit::from_local_tape(&tape).unwrap(),
            store: GcArtifactStore::new(dir.path().join("receiver"), limits()).unwrap(),
            source_dir: None,
        };
        restarted
            .verify_graph(&params, Some(&stacks))
            .unwrap()
            .expect("private artifact copy must evaluate disputes after source disconnect");

        // After table reclamation, reveal_commitments validates retained manifest.json + wots.bin.
        let retention = Retention {
            terminal: Some((Settlement::Take1, 100)),
            tip: 120,
            challenge_until: 105,
            settled: true,
            recovery_pending: false,
        };
        assert!(runtime.store.reclaim(&m, retention).unwrap());
        assert!(runtime.store.tables_reclaimed(&m).unwrap());
        assert!(
            runtime
                .store
                .verify(&g, &runtime.circuit, &m, m.commitment, m.statement.reject_hash, None)
                .is_err()
        );
        runtime.store.reveal_commitments(&g, &runtime.circuit, &m).unwrap();

        // Corrupting retained wots.bin is rejected as Permanent InvalidGraph.
        fs::write(runtime.store.root.join(m.prefix()).join(OBJECTS[0]), b"corrupt").unwrap();
        let corrupt = map_artifact_rejection(
            runtime.store.reveal_commitments(&g, &runtime.circuit, &m).unwrap_err(),
        );
        assert!(matches!(classify_failure(&corrupt), FailureClass::Permanent(_)));
        assert!(corrupt.downcast_ref::<SpecialError>().is_some());
    }
}
