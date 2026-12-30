//! Operator-only setup and independent evaluation against a locally pinned ZTAP.
use super::{
    Digest, Graph,
    input_scheme::{AssertInputScheme, Layout, MAX_CHUNKS_PER_INPUT, VERSION},
    stream::{Mode, Program, Wire},
    validity_proof::{GarblingValidityProof, M1, Manifest, Object, Statement},
    wots_translation::{self as w, ChunkKey},
};
use anyhow::{Result, ensure};
use bitcoin::hashes::{Hash, hash160};
use garbled_snark_verifier::core::s::S;
use rayon::prelude::*;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use whir_gc::binary_tape::{self, InputWidth, TOp};

pub struct Circuit {
    program: Program,
    id: Digest,
    map: Vec<(usize, usize)>,
}

/// Authenticate the operation stream independently of the private assignments.
/// Only local prover output is passed to WHIR's trusted tape decoder.
fn parse_local(bytes: &[u8]) -> Result<(Digest, binary_tape::BTape)> {
    ensure!(bytes.starts_with(b"ZTAP\x02\0\0\0") && bytes.len() >= 32, "expected a ZTAP v2 tape");
    let n = u64::from_le_bytes(bytes[8..16].try_into()?);
    ensure!(n <= bytes.len() as u64, "impossible op count");
    let tape = std::panic::catch_unwind(|| binary_tape::parse(bytes))
        .map_err(|_| anyhow::anyhow!("invalid local tape"))?;
    let end = bytes.len() - 16 * (tape.inputs.len() + tape.values.len()) - 8;
    Ok((*blake3::hash(&bytes[..end]).as_bytes(), tape))
}

impl Circuit {
    /// Build from a trusted local reference. Do not accept a template from the setup peer.
    pub fn from_local_tape(bytes: &[u8]) -> Result<Self> {
        let (id, mut tape) = parse_local(bytes)?;
        let widths = binary_tape::input_widths(&tape);
        let reads = binary_tape::input_reads(&tape);
        let mut map = Vec::new();
        for op in &tape.ops {
            if let TOp::Input(n) = op {
                let i = *n as usize;
                if reads[i] {
                    let width = match widths[i] {
                        InputWidth::Full => 128,
                        InputWidth::Bit => 1,
                        InputWidth::Byte => 8,
                        InputWidth::Kb => anyhow::bail!("unexpected KB input"),
                    };
                    map.push((i, width));
                }
            }
        }
        ensure!(map.starts_with(&[(0, 128), (1, 128)]), "expected two public digest slots");
        tape.inputs.fill(0);
        tape.values.clear();
        let program = Program::compile(tape)?;
        let circuit = Self { program, id, map };
        circuit.layout().validate()?;
        Ok(circuit)
    }

    /// Reserve the compiled plan, scratch arrays, translation and live slot space.
    pub fn working_bytes(&self) -> u64 {
        let p = &self.program;
        (16 << 20)
            + p.uses.capacity() as u64
            + p.tape.ops.len() as u64 * 1024
            + p.bits as u64 * 256
            + (p.uses.len() as u64).min(1 << 26) * 64
    }

    pub fn id(&self) -> Digest {
        self.id
    }
    pub fn layout(&self) -> Layout {
        Layout { version: VERSION, input_bits: self.program.bits, gates: self.program.gates }
    }

    /// Extract only the live input bits, in the same order as WHIR's translation pass.
    pub fn encode(&self, local_tape: &[u8], public: &[u8; 96]) -> Result<Vec<u8>> {
        let message = self.assignment(local_tape)?;
        self.layout().check(&message, public)?;
        Ok(message)
    }

    /// Map local tape words to the circuit's input order before verifying the application digest.
    pub(super) fn assignment(&self, local_tape: &[u8]) -> Result<Vec<u8>> {
        let (id, tape) = parse_local(local_tape)?;
        ensure!(id == self.id, "unexpected verifier program");
        let mut bits = Vec::with_capacity(self.program.bits as usize);
        for &(i, width) in &self.map {
            let x = tape.inputs[i];
            ensure!(width == 128 || x >> width == 0, "non-canonical input width");
            bits.extend((0..width).map(|j| x >> j & 1 == 1));
        }
        self.layout().encode(&bits)
    }
}

/// Private seed material has no serialization or debug implementation.
pub struct Operator {
    graph: Graph,
    seed: Digest,
}

impl Operator {
    /// Derive all graph secrets from a private, persistent operator master key.
    pub fn derive(configured: Option<&str>, graph: &Graph, master: &Digest) -> Result<Self> {
        graph.validate(configured)?;
        let mut hash = blake3::Hasher::new_keyed(master);
        hash.update(b"GOAT STARK GC operator v1");
        hash.update(&bincode::serialize(graph)?);
        Ok(Self { graph: graph.clone(), seed: *hash.finalize().as_bytes() })
    }

    /// Domain separation keeps translation randomness independent of revealed chain nodes.
    fn derive_bytes(&self, domain: u8, index: usize, out: &mut [u8]) {
        let mut h = blake3::Hasher::new_keyed(&self.seed);
        h.update(&[domain]);
        h.update(&(index as u64).to_le_bytes());
        h.finalize_xof().fill(out);
    }
    fn seeds(&self, index: usize) -> ChunkKey {
        let mut seeds = [[0; 20]; w::CHAINS];
        self.derive_bytes(0, index, seeds.as_flattened_mut());
        seeds
    }

    /// Stream only public artifacts. Constant wire 1 carries its selected true label.
    pub fn setup(
        &self,
        configured: Option<&str>,
        circuit: &Circuit,
        writers: [impl Write; 3],
    ) -> Result<Manifest> {
        self.graph.validate(configured)?;
        ensure!(self.graph.circuit == circuit.id, "wrong verifier circuit");
        let layout = circuit.layout();
        let [mut keys, mut table, mut gates] =
            writers.map(|out| HashWriter::new(BufWriter::with_capacity(1 << 20, out)));
        let mut delta = S::default();
        let mut constants = [[0; 16]; 2];
        let mut seed = [0; 32];
        self.derive_bytes(1, 0, &mut delta.0);
        self.derive_bytes(2, 0, constants.as_flattened_mut());
        self.derive_bytes(3, 0, &mut seed);
        ensure!(delta != S::default(), "zero label offset");
        let mut inputs = Vec::with_capacity(layout.chunks() * w::CHUNK_BITS);
        // Each batch is one Reveal input. Indexed collection keeps the wire order stable.
        for range in layout.shard_ranges() {
            let batch = range
                .into_par_iter()
                .map(|i| -> Result<_> {
                    let seeds = self.seeds(i);
                    let mut record = Vec::with_capacity(w::TABLE_BYTES + 16);
                    let labels = w::emit(&mut record, &seeds, &seed, delta, i)?;
                    Ok((seeds.map(|s| w::forward(&s, w::K)), record, labels))
                })
                .collect::<Result<Vec<_>>>()?;
            for (ends, record, labels) in batch {
                keys.write_all(ends.as_flattened())?;
                table.write_all(&record)?;
                inputs.extend(labels.into_iter().map(|label| (false, label)));
            }
        }
        let (_, reject) =
            circuit.program.run(Mode::Garble(delta, &mut gates), constants.map(S), &inputs)?;
        constants[1] = (S(constants[1]) ^ delta).0;
        let statement = Statement {
            graph: self.graph.clone(),
            layout,
            constants,
            objects: [keys.finish()?, table.finish()?, gates.finish()?],
            reject_hash: hash160::Hash::hash(&reject.0).to_byte_array(),
        };
        let manifest = Manifest { commitment: M1.commit(&statement)?, statement };
        manifest.check(configured, &self.graph, layout)?;
        Ok(manifest)
    }

    /// Sign only a frozen message. The node persists this stack before broadcast.
    pub fn sign_frozen(
        self,
        configured: Option<&str>,
        manifest: &Manifest,
        public: &[u8; 96],
        message: &[u8],
    ) -> Result<Vec<Vec<Vec<u8>>>> {
        let layout = manifest.statement.layout;
        manifest.check(configured, &self.graph, layout)?;
        layout.check(message, public)?;
        self.sign_assignment(manifest, message)
    }

    /// The application entry point checks the digest and padding before reaching this layer.
    pub(super) fn sign_assignment(
        self,
        manifest: &Manifest,
        message: &[u8],
    ) -> Result<Vec<Vec<Vec<u8>>>> {
        let mut hash = blake3::Hasher::new();
        let mut stacks = Vec::new();
        for (part, bytes) in message.chunks(MAX_CHUNKS_PER_INPUT * 3).enumerate() {
            let mut values = Vec::new();
            let mut nodes = Vec::new();
            for (i, chunk) in bytes.chunks_exact(3).enumerate() {
                let seeds = self.seeds(part * MAX_CHUNKS_PER_INPUT + i);
                hash.update(seeds.map(|s| w::forward(&s, w::K)).as_flattened());
                let bits: [bool; 24] = std::array::from_fn(|j| chunk[j / 8] >> (j % 8) & 1 == 1);
                let digits = w::chunk_values(&bits);
                values.push(digits);
                nodes.push(std::array::from_fn(|j| w::forward(&seeds[j], digits[j] as usize)));
            }
            stacks.push(w::stack(&values, &nodes));
        }
        ensure!(
            hash.finalize().as_bytes() == &manifest.statement.objects[0].hash,
            "wrong signing key"
        );
        Ok(stacks)
    }
}

struct HashWriter<W> {
    out: W,
    hash: blake3::Hasher,
    bytes: u64,
}
impl<W: Write> HashWriter<W> {
    fn new(out: W) -> Self {
        Self { out, hash: blake3::Hasher::new(), bytes: 0 }
    }
    fn finish(mut self) -> Result<Object> {
        self.flush()?;
        Ok(Object { bytes: self.bytes, hash: *self.hash.finalize().as_bytes() })
    }
}
impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.out.write(buf)?;
        self.hash.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// Verify length and digest on the same open handle later used for evaluation.
pub fn verify_object(reader: &mut (impl Read + Seek), object: Object) -> Result<()> {
    ensure!(reader.seek(SeekFrom::End(0))? == object.bytes, "GC length mismatch");
    reader.rewind()?;
    let mut hash = blake3::Hasher::new();
    hash.update_reader(&mut *reader)?;
    ensure!(hash.finalize().as_bytes() == &object.hash, "GC digest mismatch");
    reader.rewind()?;
    Ok(())
}

/// The challenger owns only the agreed public data and a local circuit.
pub struct Accepted<'a, R> {
    circuit: &'a Circuit,
    manifest: &'a Manifest,
    keys: Vec<ChunkKey>,
    table: BufReader<R>,
    gates: BufReader<R>,
}

/// Bind the artifacts to the locally expected graph, D commitment and manifest.
pub fn accept<'a, R: Read + Seek>(
    configured: Option<&str>,
    graph: &Graph,
    circuit: &'a Circuit,
    manifest: &'a Manifest,
    agreed: Digest,
    lock: [u8; 20],
    mut readers: [R; 3],
) -> Result<Accepted<'a, R>> {
    manifest.check(configured, graph, circuit.layout())?;
    ensure!(
        graph.circuit == circuit.id
            && manifest.commitment == agreed
            && manifest.statement.reject_hash == lock,
        "GC agreement mismatch"
    );
    for (reader, obj) in readers.iter_mut().zip(manifest.statement.objects) {
        verify_object(reader, obj)?;
    }
    let [keys, table, gates] = readers;
    let mut reader = BufReader::new(keys);
    let mut keys = vec![[[0; 20]; w::CHAINS]; circuit.layout().chunks()];
    for key in &mut keys {
        reader.read_exact(key.as_flattened_mut())?;
    }
    w::check_key(&keys).map_err(|pair| anyhow::anyhow!("invalid WOTS ends {pair:?}"))?;
    Ok(Accepted {
        circuit,
        manifest,
        keys,
        table: BufReader::with_capacity(1 << 20, table),
        gates: BufReader::with_capacity(1 << 20, gates),
    })
}

impl<R: Read> Accepted<'_, R> {
    pub fn reveal_commitments(&self) -> Result<super::publication::RevealCommitments> {
        super::publication::RevealCommitments::from_checked_keys(
            &self.manifest.statement.graph,
            &self.keys,
        )
    }

    /// Build from the checked local circuit and manifest without serializing the WOTS object.
    pub fn publication(
        &self,
        configured: Option<&str>,
        kickoff: goat::transactions::base::Input,
        terms: &super::publication::Terms<'_>,
    ) -> Result<super::publication::Publication> {
        super::publication::Publication::build(
            configured,
            &self.manifest.statement.graph,
            self.circuit.layout(),
            self.manifest,
            &self.keys,
            kickoff,
            terms,
        )
    }

    /// Decode the WOTS stack of each Reveal input, excluding authorization and Taproot items.
    /// Return a reject preimage only when it opens the previously agreed D lock.
    pub fn evaluate(mut self, stacks: &[Vec<Vec<u8>>]) -> Result<Option<[u8; 16]>> {
        let layout = self.manifest.statement.layout;
        ensure!(
            stacks.len() == self.keys.len().div_ceil(MAX_CHUNKS_PER_INPUT),
            "wrong reveal count"
        );
        let mut tag = [0; 16];
        self.table.read_exact(&mut tag)?;
        let mut inputs: Vec<Wire> = Vec::with_capacity(layout.chunks() * w::CHUNK_BITS);
        for (part, (keys, items)) in self.keys.chunks(MAX_CHUNKS_PER_INPUT).zip(stacks).enumerate()
        {
            let sig = layout.parse_shard(part, items)?;
            let mut records = vec![0u8; w::TABLE_BYTES * keys.len()];
            self.table.read_exact(&mut records)?;
            let chunks = records
                .par_chunks_exact(w::TABLE_BYTES)
                .enumerate()
                .map(|(i, mut bytes)| {
                    let index = part * MAX_CHUNKS_PER_INPUT + i;
                    w::open(&mut bytes, tag, index, &keys[i], &sig.values[i], &sig.nodes[i])
                })
                .collect::<Result<Vec<_>>>()?;
            inputs.extend(chunks.into_iter().flatten());
        }
        let (valid, label) = self.circuit.program.run(
            Mode::Evaluate(&mut self.gates),
            self.manifest.statement.constants.map(S),
            &inputs,
        )?;
        let opens =
            hash160::Hash::hash(&label.0).to_byte_array() == self.manifest.statement.reject_hash;
        ensure!(valid != opens, "inconsistent output commitment");
        Ok(opens.then_some(label.0))
    }
}
