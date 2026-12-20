//! HASH160 WOTS translation adapted from GOATNetwork/bitcoin-stark-verifier
//! whir-gc/tests/dispute/wots_translation.rs (82a7b505, MIT).
//! Only one chunk's grid and points are materialized at a time.
use anyhow::{Context, Result as AnyResult, ensure};
use bitcoin::hashes::{Hash, hash160};
use garbled_snark_verifier::core::s::S;
use p3_binary_field::Ghash128;
use p3_field::{PrimeCharacteristicRing, RawDataSerializable};
use rayon::prelude::*;
use std::io::{Read, Write};

/// Bits per digit, the largest digit, digits and chains per chunk.
pub const D: usize = 3;
pub const K: usize = (1 << D) - 1;
pub const DIGITS: usize = 8;
pub const CHAINS: usize = DIGITS + 2;
pub const CHUNK_BITS: usize = D * DIGITS;
/// The largest checksum, and its radix: `W = RADIX u + r`.
pub const W_MAX: usize = DIGITS * K;
pub const RADIX: usize = K + 1;
/// Points of a label, by value: `7 * 7` base points and 8 or 6 helpers.
pub const POINTS: [usize; 2] = [57, 55];
pub const POINTS_PER_BIT: usize = POINTS[0] + POINTS[1];
/// Grid cells per chunk: every `(u, r)` with `8u + r ≤ 56`.
pub const GRID: usize = 57;

pub type Node = [u8; 20];
pub type Block = [u8; 16];

pub fn hash_node(n: &Node) -> Node {
    hash160::Hash::hash(n).to_byte_array()
}

/// `n` hashed `steps` times.
pub fn forward(n: &Node, steps: usize) -> Node {
    (0..steps).fold(*n, |acc, _| hash_node(&acc))
}

const KAPPA0: u8 = 0;
const KAPPA_STEP: u8 = 1;
const COEFFICIENT: u8 = 2;
const POINT_PAD: u8 = 3;
const GRID_PAD: u8 = 4;
const INSTANCE: u8 = 5;

fn prf(tag: u8, parts: &[&[u8]]) -> Block {
    let mut h = blake3::Hasher::new();
    h.update(&[tag]);
    for p in parts {
        h.update(p);
    }
    h.finalize().as_bytes()[..16].try_into().unwrap()
}

fn xor(a: Block, b: Block) -> Block {
    core::array::from_fn(|i| a[i] ^ b[i])
}

fn field(b: Block) -> Ghash128 {
    Ghash128::from_le_bytes(b)
}

fn block(f: Ghash128) -> Block {
    let mut b = [0u8; 16];
    for (o, v) in b.iter_mut().zip(f.into_bytes()) {
        *o = v;
    }
    b
}

/// The polynomial id of input bit `bit` at `value`.
pub fn id(bit: usize, value: bool) -> [u8; 8] {
    (2 * bit as u64 + u64::from(value)).to_le_bytes()
}

/// The public x-coordinate of a label's point `l`: `l + 1`, nonzero and
/// distinct.
fn x_of(l: usize) -> Ghash128 {
    Ghash128::from_le_bytes((l as u128 + 1).to_le_bytes())
}

/// `κ_{m+1}` from `κ_m`, salted by the instance, the chunk and `m`.
pub fn kappa_step(tag: &Block, chunk: usize, m: usize, k: &Block) -> Block {
    prf(KAPPA_STEP, &[tag, &(chunk as u64).to_le_bytes(), &[m as u8], k])
}

/// `κ_from .. κ_W_MAX` of `chunk` from `κ_from`, indexed from `from`.
fn kappa_chain(tag: &Block, chunk: usize, kappa: Block, from: usize) -> Vec<Block> {
    let mut chain = vec![kappa];
    for m in from..W_MAX {
        let next = kappa_step(tag, chunk, m, chain.last().unwrap());
        chain.push(next);
    }
    chain
}

fn coefficient(tag: &Block, id: &[u8; 8], kappa: &Block) -> Ghash128 {
    field(prf(COEFFICIENT, &[tag, id, kappa]))
}

pub fn point_pad(tag: &Block, node: &Node, id: &[u8; 8], l: usize) -> Block {
    prf(POINT_PAD, &[tag, node, id, &[l as u8]])
}

pub fn grid_pad(tag: &Block, chunk: usize, u: usize, r: usize, s1: &Node, s2: &Node) -> Block {
    prf(GRID_PAD, &[tag, &(chunk as u64).to_le_bytes(), &[u as u8, r as u8], s1, s2])
}

/// The grid cell of `(u, r)`. The valid cells, row by row, are exactly
/// `W = 0..=56`, so a cell's index is its `W`.
pub fn cell(u: usize, r: usize) -> usize {
    assert!(RADIX * u + r <= W_MAX && r < RADIX);
    RADIX * u + r
}

/// The threshold shift `δ = 1 - B_K`: value `K` has every bit set, so the
/// labels of 1 open there with no helper and those of 0 need one more point.
pub fn shift(value: bool) -> usize {
    usize::from(!value)
}

/// `h_k = 1 + B_k - B_{k+1}` for the label of bit `p` at `value`.
pub fn helpers(p: usize, value: bool) -> [usize; K] {
    let has = |k: usize| usize::from(((k >> p) & 1 == 1) == value);
    core::array::from_fn(|k| 1 + has(k) - has(k + 1))
}

/// The points of the label of digit `j`, bit `p`, at `value`, in order: the
/// digit and chain node each is under.
pub fn layout(j: usize, p: usize, value: bool) -> Vec<(usize, usize)> {
    let h = helpers(p, value);
    let mut out = Vec::with_capacity(POINTS[usize::from(value)]);
    for i in 0..DIGITS {
        for (k, &hk) in h.iter().enumerate() {
            let count = if i == j { hk } else { 1 };
            out.extend(std::iter::repeat_n((i, k), count));
        }
    }
    assert_eq!(out.len(), POINTS[usize::from(value)]);
    out
}

/// The digits of a chunk's 24 bits, least significant bit first, with the
/// checksum digits `u` and `r`.
pub fn chunk_values(bits: &[bool]) -> [u8; CHAINS] {
    assert_eq!(bits.len(), CHUNK_BITS);
    let mut v = [0u8; CHAINS];
    for i in 0..DIGITS {
        v[i] = (0..D).map(|p| u8::from(bits[D * i + p]) << p).sum();
    }
    let w: usize = v[..DIGITS].iter().map(|&x| K - x as usize).sum();
    v[DIGITS] = (w / RADIX) as u8;
    v[DIGITS + 1] = (w % RADIX) as u8;
    v
}

pub type ChunkKey = [Node; CHAINS];
pub const TABLE_BYTES: usize = 16 * (GRID + CHUNK_BITS * POINTS_PER_BIT);

/// A signature: per chunk, each chain's value and revealed node.
#[derive(Clone)]
pub struct Signature {
    pub values: Vec<[u8; CHAINS]>,
    pub nodes: Vec<[Node; CHAINS]>,
}
/// What the Assert script checks of a chunk, off chain: every node hashes to
/// its end, and the checksum digits carry `W`.
pub fn chunk_verifies(
    ends: &[Node; CHAINS],
    values: &[u8; CHAINS],
    nodes: &[Node; CHAINS],
) -> bool {
    let chains = (0..CHAINS)
        .all(|i| values[i] as usize <= K && forward(&nodes[i], K - values[i] as usize) == ends[i]);
    let digits: usize = values[..DIGITS].iter().map(|&x| x as usize).sum();
    chains && digits + RADIX * values[DIGITS] as usize + values[DIGITS + 1] as usize == W_MAX
}

/// The challenger's setup check of the operator's key: no chain end is 0 to
/// `K` hashes forward of another, so a digit above `K` cannot `OP_PICK` a
/// later chain's node that hashes to its own end and equals this chain's.
/// Returns the first offending pair `(c, c')`, flat chain indices with
/// `forward(end_c, j) == end_c'`. Honest keys pass but with probability
/// about `2^-160` per pair.
pub fn check_key(ends: &[[Node; CHAINS]]) -> Result<(), (usize, usize)> {
    let flat: Vec<&Node> = ends.iter().flatten().collect();
    let mut index = std::collections::HashMap::with_capacity(flat.len());
    for (c, end) in flat.iter().enumerate() {
        if let Some(&first) = index.get(*end) {
            return Err((first, c));
        }
        index.insert(**end, c);
    }
    flat.par_iter().enumerate().try_for_each(|(c, end)| {
        let mut node = **end;
        for _ in 0..K {
            node = hash_node(&node);
            if let Some(&other) = index.get(&node) {
                return Err((c, other));
            }
        }
        Ok(())
    })
}

/// A digit item as consensus reads it: a script number of at most 4 bytes,
/// little-endian magnitude with the sign in the top bit of the last byte.
/// Tapscript checks minimal encoding only as policy, so `[07 00]` is 7 and
/// `0x80`, negative zero, is 0. `None` for what `OP_PICK` cannot take as a
/// digit: over 4 bytes, negative, or above `K`.
pub fn decode_digit(item: &[u8]) -> Option<u8> {
    if item.len() > 4 {
        return None;
    }
    let Some((&last, _)) = item.split_last() else { return Some(0) };
    let magnitude = item.iter().enumerate().fold(0u32, |acc, (i, &b)| {
        let b = if i + 1 == item.len() { b & 0x7f } else { b };
        acc | (u32::from(b) << (8 * i))
    });
    if last & 0x80 != 0 && magnitude != 0 {
        return None;
    }
    (magnitude as usize <= K).then_some(magnitude as u8)
}

impl Signature {
    /// The challenger's reading of an Assert's WOTS items, the inverse of
    /// `stack`: bottom of the stack first, every digit through
    /// `decode_digit`. `None` if the items are not `chunks` chunks of nodes
    /// and digits.
    pub fn from_stack(items: &[Vec<u8>], chunks: usize) -> Option<Self> {
        if items.len() != 2 * CHAINS * chunks {
            return None;
        }
        let mut values = vec![[0u8; CHAINS]; chunks];
        let mut nodes = vec![[[0u8; 20]; CHAINS]; chunks];
        let mut pairs = items.chunks(2);
        for c in (0..chunks).rev() {
            for i in (0..CHAINS).rev() {
                let pair = pairs.next()?;
                nodes[c][i] = pair[0].as_slice().try_into().ok()?;
                values[c][i] = decode_digit(&pair[1])?;
            }
        }
        Some(Self { values, nodes })
    }
}

/// The translation table, all public: per chunk `GRID` cells, per input bit
/// `POINTS_PER_BIT` points (value 0's, then value 1's).
pub struct Table {
    pub tag: Block,
    pub grid: Vec<Block>,
    pub points: Vec<Block>,
}

impl Table {
    fn label_points(&self, bit: usize, value: bool) -> &[Block] {
        let at = (bit % CHUNK_BITS) * POINTS_PER_BIT + if value { POINTS[0] } else { 0 };
        &self.points[at..at + POINTS[usize::from(value)]]
    }
}

/// Horner's rule.
fn evaluate(coefficients: &[Ghash128], x: Ghash128) -> Ghash128 {
    coefficients.iter().rev().fold(Ghash128::ZERO, |acc, &c| acc * x + c)
}

/// Write the translation for one global chunk index and return its private zero labels.
pub(super) fn emit(
    out: &mut impl Write,
    seeds: &ChunkKey,
    seed: &[u8; 32],
    delta: S,
    c: usize,
) -> AnyResult<Vec<S>> {
    let tag = prf(INSTANCE, &[seed]);
    if c == 0 {
        out.write_all(&tag)?;
    }
    let delta = field(delta.0);
    let kappa = kappa_chain(&tag, c, prf(KAPPA0, &[seed, &(c as u64).to_le_bytes()]), 0);
    let nodes: [[Node; K + 1]; CHAINS] = seeds.map(|s| core::array::from_fn(|k| forward(&s, k)));
    let mut grid = Vec::with_capacity(GRID);
    for u in 0..RADIX {
        for r in 0..RADIX {
            if RADIX * u + r <= W_MAX {
                let pad = grid_pad(&tag, c, u, r, &nodes[DIGITS][u], &nodes[DIGITS + 1][r]);
                grid.push(xor(kappa[RADIX * u + r], pad));
            }
        }
    }
    assert_eq!(grid.len(), GRID);
    let mut points = Vec::with_capacity(CHUNK_BITS * POINTS_PER_BIT);
    let mut labels0 = Vec::with_capacity(CHUNK_BITS);
    for j in 0..DIGITS {
        for p in 0..D {
            let bit = c * CHUNK_BITS + D * j + p;
            let label1 = coefficient(&tag, &id(bit, true), &kappa[0]);
            let label0 = label1 + delta;
            labels0.push(S(block(label0)));
            for value in [false, true] {
                let d = shift(value);
                let ident = id(bit, value);
                let coefficients: Vec<Ghash128> = (0..W_MAX + d)
                    .map(|m| if m < d { label0 } else { coefficient(&tag, &ident, &kappa[m - d]) })
                    .collect();
                for (l, (i, k)) in layout(j, p, value).into_iter().enumerate() {
                    let y = evaluate(&coefficients, x_of(l));
                    points.push(xor(block(y), point_pad(&tag, &nodes[i][k], &ident, l)));
                }
            }
        }
    }

    for block in grid.iter().chain(&points) {
        out.write_all(block)?;
    }
    Ok(labels0)
}
/// What a holder of chain nodes and one grid cell can open in a chunk: per
/// digit its lowest node, and the lowest `κ` with its index.
#[derive(Clone)]
pub struct View {
    pub low: [u8; DIGITS],
    pub nodes: [Node; DIGITS],
    pub w: usize,
    pub kappa: Block,
}

/// The view a signed chunk gives: its digit nodes, and `κ_W` from the cell
/// its checksum nodes open.
pub fn view(table: &Table, chunk: usize, values: &[u8; CHAINS], nodes: &[Node; CHAINS]) -> View {
    let (u, r) = (values[DIGITS] as usize, values[DIGITS + 1] as usize);
    let pad = grid_pad(&table.tag, chunk, u, r, &nodes[DIGITS], &nodes[DIGITS + 1]);
    View {
        low: values[..DIGITS].try_into().unwrap(),
        nodes: nodes[..DIGITS].try_into().unwrap(),
        w: RADIX * u + r,
        kappa: xor(table.grid[cell(u, r)], pad),
    }
}

/// The label of digit `j`, bit `p`, at `value` from `view`, if the view opens
/// enough of its points: decrypt every point under a reachable node, subtract
/// the coefficients `κ` gives, and interpolate the rest at 0.
pub fn recover(
    table: &Table,
    chunk: usize,
    view: &View,
    j: usize,
    p: usize,
    value: bool,
) -> Option<S> {
    recover_with_shift(table, chunk, view, j, p, value, shift(value))
}

/// `recover` assuming the label's coefficients are offset by `d`: `W + d`
/// unknowns, and `c_m = H'(id ‖ κ_{m-d})` for `W + d ≤ m ≤ 55 + δ`, the
/// public degree. An adversary is free to try either offset; only the
/// label's own opens it, and only when earned.
pub fn recover_with_shift(
    table: &Table,
    chunk: usize,
    view: &View,
    j: usize,
    p: usize,
    value: bool,
    d: usize,
) -> Option<S> {
    let bit = chunk * CHUNK_BITS + D * j + p;
    let ident = id(bit, value);
    let t = view.w + d;
    let kappa = kappa_chain(&table.tag, chunk, view.kappa, view.w);
    // c_m for m ≥ t, from κ_{m-δ}, m - δ ≥ W.
    let known: Vec<Ghash128> = (t..W_MAX + shift(value))
        .map(|m| coefficient(&table.tag, &ident, &kappa[m - d - view.w]))
        .collect();
    let cts = table.label_points(bit, value);
    let mut xs = Vec::with_capacity(t);
    let mut ys = Vec::with_capacity(t);
    for (l, (i, k)) in layout(j, p, value).into_iter().enumerate() {
        if k >= view.low[i] as usize && xs.len() < t {
            let node = forward(&view.nodes[i], k - view.low[i] as usize);
            let x = x_of(l);
            let y = field(xor(cts[l], point_pad(&table.tag, &node, &ident, l)));
            // Subtract the known high part: x^t Σ c_m x^(m-t).
            let high = evaluate(&known, x) * x.exp_u64(t as u64);
            xs.push(x);
            ys.push(y + high);
        }
    }
    if xs.len() < t {
        return None;
    }
    if t == 0 {
        return Some(S(block(known[0])));
    }
    Some(S(block(interpolate_at_zero(&xs, &ys))))
}

/// Lagrange interpolation at 0: `Σ y_l Π_{q≠l} x_q / (x_q - x_l)`, the
/// denominators inverted in one batch.
fn interpolate_at_zero(xs: &[Ghash128], ys: &[Ghash128]) -> Ghash128 {
    let n = xs.len();
    let numerator = xs.iter().fold(Ghash128::ONE, |acc, &x| acc * x);
    let denominators: Vec<Ghash128> = (0..n)
        .map(|l| (0..n).filter(|&q| q != l).fold(xs[l], |acc, q| acc * (xs[q] + xs[l])))
        .collect();
    // Batch inversion: prefix products, one inverse, then back.
    let mut prefix = Vec::with_capacity(n);
    let mut acc = Ghash128::ONE;
    for &d in &denominators {
        prefix.push(acc);
        acc *= d;
    }
    let mut inverse = acc.invert_or_zero();
    let mut sum = Ghash128::ZERO;
    for l in (0..n).rev() {
        let inv_l = inverse * prefix[l];
        inverse *= denominators[l];
        sum += ys[l] * inv_l;
    }
    sum * numerator
}
pub fn stack(values: &[[u8; CHAINS]], nodes: &[[Node; CHAINS]]) -> Vec<Vec<u8>> {
    let mut items = Vec::with_capacity(2 * CHAINS * values.len());
    for (v, n) in values.iter().zip(nodes).rev() {
        for i in (0..CHAINS).rev() {
            items.push(n[i].to_vec());
            items.push(if v[i] == 0 { vec![] } else { vec![v[i]] });
        }
    }
    items
}

/// Read exactly one chunk and recover labels only after checking all ten chain ends.
pub(super) fn open(
    input: &mut impl Read,
    tag: Block,
    index: usize,
    key: &ChunkKey,
    digits: &[u8; CHAINS],
    nodes: &ChunkKey,
) -> AnyResult<Vec<(bool, S)>> {
    ensure!(chunk_verifies(key, digits, nodes), "invalid WOTS chunk {index}");
    let mut table = Table {
        tag,
        grid: vec![[0; 16]; GRID],
        points: vec![[0; 16]; CHUNK_BITS * POINTS_PER_BIT],
    };
    input.read_exact(table.grid.as_flattened_mut())?;
    input.read_exact(table.points.as_flattened_mut())?;
    let view = view(&table, index, digits, nodes);
    let mut labels = Vec::with_capacity(CHUNK_BITS);
    for (j, digit) in digits[..DIGITS].iter().enumerate() {
        for p in 0..D {
            let value = (digit >> p) & 1 == 1;
            labels.push((
                value,
                recover(&table, index, &view, j, p, value).context("missing translation point")?,
            ));
        }
    }
    Ok(labels)
}
