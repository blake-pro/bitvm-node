//! Two deterministic passes use one byte per wire and labels only for live slots.
//! The prover and verifier never materialize the gate list or ciphertext vector.
use anyhow::{Result, ensure};
use garbled_snark_verifier::{
    circuits::sect233k1::{
        builder::{
            CircuitTrait, CustomGateParams, CustomGateType, GateCounts, GateOperation, Template,
        },
        stream::ValuedBuilder,
    },
    core::{
        gate::{GateType, gate_evaluate, gate_garbled_with_delta},
        s::S,
    },
};
use std::io::{Read, Write};
use whir_gc::{
    binary_tape::{self, BTape, Options},
    ziren::{Count, Probe},
};

pub(super) type Wire = (bool, S);
pub(super) enum Mode<'a> {
    Plan(Vec<u8>),
    Garble(S, &'a mut dyn Write),
    Evaluate(&'a mut dyn Read),
}
struct Pass<'a> {
    mode: Mode<'a>,
    count: Count,
    uses: &'a [u8],
    slots: Vec<(Wire, u8)>,
    free: Vec<usize>,
    inputs: &'a [Wire],
    cursor: usize,
    error: Option<std::io::Error>,
}

impl Pass<'_> {
    /// Allocate by creation index during planning and by live slot during execution.
    fn alloc(&mut self, wire: Wire) -> usize {
        let serial = self.count.next_wire() - 1;
        if let Mode::Plan(uses) = &mut self.mode {
            uses.push(0);
            return serial;
        }
        let slot = (wire, self.uses[serial]);
        if let Some(i) = self.free.pop() {
            self.slots[i] = slot;
            i
        } else {
            self.slots.push(slot);
            self.slots.len() - 1
        }
    }

    /// Saturated references, including the two constant wires, stay pinned.
    fn take(&mut self, i: usize) -> Wire {
        let (wire, left) = &mut self.slots[i];
        if *left != u8::MAX {
            *left -= 1;
            if *left == 0 {
                self.free.push(i);
            }
        }
        *wire
    }

    /// Unused WOTS bits participate in the verdict, so incorrect padding opens D.
    fn constrain_padding(&mut self, mut output: usize, bits: usize) -> usize {
        for index in (256..264).chain(bits + 8..padded(bits)) {
            let wire = self.fresh_one();
            if !matches!(self.mode, Mode::Plan(_)) {
                self.slots[wire].0 = self.inputs[index];
            }
            let zero = self.xor_wire(wire, 1);
            output = self.and_wire(output, zero);
        }
        output
    }

    /// Delegate gate folding to WHIR's counter so both passes assign identical gids.
    fn gate(&mut self, kind: GateType, x: usize, y: usize) -> usize {
        let before = self.count.next_wire();
        let folded = match kind {
            GateType::Xor => self.count.xor_wire(x, y),
            GateType::Or => self.count.or_wire(x, y),
            _ => self.count.and_wire(x, y),
        };
        if self.count.next_wire() == before {
            return folded;
        }
        if let Mode::Plan(uses) = &mut self.mode {
            for i in [x, y] {
                uses[i] = uses[i].saturating_add(1);
            }
            return self.alloc(Wire::default());
        }
        let (vx, a) = self.take(x);
        let (vy, b) = self.take(y);
        if kind == GateType::Xor {
            return self.alloc((vx ^ vy, a ^ b));
        }
        let id = (self.count.and + self.count.or - 1) as u32;
        let label = match &mut self.mode {
            Mode::Garble(delta, out) => {
                let (c, ct) = gate_garbled_with_delta(a, b, id, kind, *delta, None);
                if self.error.is_none() {
                    self.error = out.write_all(&ct.expect("non-free gate").0).err();
                }
                c
            }
            Mode::Evaluate(input) => {
                let mut ct = S::default();
                if self.error.is_none() {
                    self.error = input.read_exact(&mut ct.0).err();
                }
                gate_evaluate(kind, vx, a, b, Some(ct), id, None)
            }
            Mode::Plan(_) => unreachable!(),
        };
        self.alloc((if kind == GateType::Or { vx | vy } else { vx & vy }, label))
    }
}

impl CircuitTrait for Pass<'_> {
    fn fresh_one(&mut self) -> usize {
        self.count.fresh_one();
        self.alloc(Wire::default())
    }
    fn fresh<const N: usize>(&mut self) -> [usize; N] {
        std::array::from_fn(|_| self.fresh_one())
    }
    fn zero(&mut self) -> usize {
        0
    }
    fn one(&mut self) -> usize {
        1
    }
    fn xor_wire(&mut self, x: usize, y: usize) -> usize {
        self.gate(GateType::Xor, x, y)
    }
    fn or_wire(&mut self, x: usize, y: usize) -> usize {
        self.gate(GateType::Or, x, y)
    }
    fn and_wire(&mut self, x: usize, y: usize) -> usize {
        self.gate(GateType::And, x, y)
    }
    fn next_wire(&self) -> usize {
        self.count.next_wire()
    }
    fn gate_counts(&self) -> GateCounts {
        self.count.gate_counts()
    }
    fn get_gates(&self) -> &Vec<GateOperation> {
        self.count.get_gates()
    }
    fn push_custom_gate(&mut self, _: CustomGateParams, _: usize) {
        unreachable!("ZTAP has no custom gates")
    }
    fn init_circuit_config_for_custom_gate(&mut self, _: CustomGateType) -> &Template {
        unreachable!("ZTAP has no custom gates")
    }
    fn get_template(&self, _: CustomGateType) -> Option<&Template> {
        None
    }
}
impl ValuedBuilder for Pass<'_> {
    fn set_input(&mut self, wire: usize, _: bool) {
        if !matches!(self.mode, Mode::Plan(_)) {
            self.slots[wire].0 =
                self.inputs[if self.cursor < 256 { self.cursor } else { self.cursor + 8 }];
        }
        self.cursor += 1;
    }
}
impl Probe for Pass<'_> {
    fn probe(&self, wire: usize) -> bool {
        self.slots[wire].0.0
    }
}

/// Compile a local verifier once. Only the gate stream, never a prover assignment, is replayed.
pub(super) struct Program {
    pub tape: BTape,
    pub uses: Vec<u8>,
    pub gates: u32,
    pub bits: u32,
}

fn padded(bits: usize) -> usize {
    (bits + 8).next_multiple_of(24)
}

impl Program {
    pub fn compile(tape: BTape) -> Result<Self> {
        let mut pass = Pass {
            mode: Mode::Plan(vec![255, 255]),
            count: Count::default(),
            uses: &[],
            slots: vec![],
            free: vec![],
            inputs: &[],
            cursor: 0,
            error: None,
        };
        let report = binary_tape::translate(
            &mut pass,
            &tape,
            &tape.inputs,
            Options { check_values: false, limit: None },
        );
        let output = pass.constrain_padding(report.output, report.input_bits);
        let Mode::Plan(mut uses) = pass.mode else { unreachable!() };
        ensure!(
            report.output > 1 && report.input_bits == pass.cursor,
            "constant verdict or invalid input map"
        );
        uses[output] = 255;
        let gates = u32::try_from(pass.count.and + pass.count.or)?;
        Ok(Self { tape, uses, gates, bits: report.input_bits.try_into()? })
    }

    /// Use selected constant labels during evaluation and zero labels while garbling.
    pub fn run<'a>(
        &'a self,
        mode: Mode<'a>,
        constants: [S; 2],
        inputs: &'a [Wire],
    ) -> Result<Wire> {
        ensure!(inputs.len() == padded(self.bits as usize), "wrong GC input count");
        let mut pass = Pass {
            mode,
            count: Count::default(),
            uses: &self.uses,
            slots: vec![((false, constants[0]), 255), ((true, constants[1]), 255)],
            free: vec![],
            inputs,
            cursor: 0,
            error: None,
        };
        let report = binary_tape::translate(
            &mut pass,
            &self.tape,
            &self.tape.inputs,
            Options { check_values: false, limit: None },
        );
        let output = pass.constrain_padding(report.output, report.input_bits);
        if let Some(err) = pass.error {
            return Err(err.into());
        }
        ensure!(
            pass.count.next_wire() == self.uses.len()
                && pass.cursor == self.bits as usize
                && pass.count.and + pass.count.or == self.gates as usize,
            "inconsistent GC replay"
        );
        Ok(pass.slots[output].0)
    }
}
