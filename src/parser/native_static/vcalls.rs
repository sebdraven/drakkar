//! `--native --native-vcalls`: in the code of an AArch64 ELF, the indirect
//! calls (blr, br) whose target was loaded from a requested offset, that is the
//! calls through one slot of a method table. Nothing is executed. Labels
//! defined in [`super::legend`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::panic::AssertUnwindSafe;

use serde::Serialize;

use super::decode::{decode, Addr, Arch, Expr, Flow, Insn, Op, Via};
use super::disasm::context;
use super::find::{form, register, signed_hex, ACCESS_STORE, SP};
use super::native_strings::{code_addresses, code_bounds, FnBound};
use super::xrefs::{branch, KIND_CALL, KIND_JUMP};
use super::{hex, parse_elf, ElfReport};

pub const DEFAULT_VCALLS_MAX: usize = 2000;
pub const DEFAULT_VCALLS_FRAGMENT_FANOUT: usize = 8;
const FRAGMENT_MAX: u64 = 64;
const LR: u8 = 30;
const LAST_SCRATCH: u8 = 18;

/// `--native-vcalls <elf|*>` and its filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcallsOptions {
    /// ELF path; `None` for `*`.
    pub elf: Option<String>,
    pub slots: Vec<i64>,
    pub functions: Vec<u64>,
    pub max: usize,
    pub fragment_fanout: usize,
}

impl Default for VcallsOptions {
    fn default() -> Self {
        VcallsOptions {
            elf: None,
            slots: Vec::new(),
            functions: Vec::new(),
            max: DEFAULT_VCALLS_MAX,
            fragment_fanout: DEFAULT_VCALLS_FRAGMENT_FANOUT,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VcallsReport {
    pub elf: String,
    pub matches_total: usize,
    pub functions_total: usize,
    pub truncated: bool,
    pub functions: Vec<VcallsFunction>,
    pub matches: Vec<VcallsMatch>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VcallsFunction {
    pub fn_start: String,
    pub fn_end: Option<String>,
    pub bound: &'static str,
    pub counts: Vec<VcallsCount>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VcallsCount {
    pub slot: String,
    pub calls: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct VcallsMatch {
    pub fn_start: Option<String>,
    pub fn_end: Option<String>,
    pub call_addr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jump_addr: Option<String>,
    pub mnemonic: String,
    pub target_reg: String,
    pub slot: String,
    pub load_addr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via_fragment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_in_fragment: Option<bool>,
    pub shared: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fragment_callers: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table_src: Option<VcallsSource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_src: Option<VcallsSource>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VcallsSource {
    pub insn_addr: String,
    pub base: String,
    pub off: String,
}

/// 8-byte load made at `at` from `[base, #off]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Source {
    at: u64,
    base: u8,
    off: i64,
}

fn rendered(src: Source) -> VcallsSource {
    VcallsSource {
        insn_addr: hex(src.at),
        base: register(src.base),
        off: signed_hex(src.off),
    }
}

/// Value of a register: written by the load `src`, made inside the fragment
/// `via` if any; `table`: the load that had written `base`, when known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Loaded {
    src: Source,
    via: Option<u64>,
    table: Option<Source>,
}

/// x0..x30, `None` for unknown; stack slots by offset from sp.
#[derive(Clone, Debug, Default)]
struct State {
    regs: [Option<Loaded>; 31],
    stack: BTreeMap<i64, Loaded>,
}

impl State {
    fn get(&self, reg: u8) -> Option<Loaded> {
        self.regs.get(usize::from(reg)).copied().flatten()
    }

    fn put(&mut self, reg: u8, value: Option<Loaded>) {
        if let Some(slot) = self.regs.get_mut(usize::from(reg)) {
            *slot = value;
        }
    }

    /// AAPCS64: x0..x18 and x30 are not preserved across a call.
    fn call(&mut self) {
        for reg in (0..=LAST_SCRATCH).chain([LR]) {
            self.put(reg, None);
        }
        self.stack.clear();
    }

    fn forget(&mut self, from: i64, len: i64) {
        let apart = |at: i64| at + 8 <= from || at >= from + len;
        self.stack.retain(|&at, _| apart(at));
    }
}

/// Instruction at `.0`, its word, its decoding.
type Step = (u64, u32, Insn);

/// Register and stack effects of `insn`, word `w` at `at`; its loads are
/// tagged with `via`.
fn step(state: &mut State, at: u64, w: u32, insn: &Insn, via: Option<u64>) {
    let before = state.regs;
    let held = |reg: u8| before.get(usize::from(reg)).copied().flatten();
    let stored = form(w).filter(|f| f.access == ACCESS_STORE);
    if let Some(f) = stored.filter(|f| f.base == SP) {
        let width = f.size as i64 * if f.pair { 2 } else { 1 };
        state.forget(f.offset, width);
    }
    let wide = stored.is_some_and(|f| f.size == 8);
    for op in &insn.ops {
        match *op {
            Op::Set(SP, _) => state.stack.clear(),
            Op::Set(reg, Expr::Reg(from)) if is_mov(w) => state.put(reg, held(from)),
            Op::Set(reg, _) => state.put(reg, None),
            Op::Load(reg, Addr::Base(SP, off), 8) => {
                let value = state.stack.get(&off).copied();
                state.put(reg, value);
            }
            Op::Load(reg, Addr::Base(base, off), 8) => {
                let src = Source { at, base, off };
                let table = held(base).map(|l| l.src);
                state.put(reg, Some(Loaded { src, via, table }));
            }
            Op::Load(reg, _, _) => state.put(reg, None),
            Op::Store(Expr::Reg(from), Addr::Base(SP, off)) if wide => {
                if let Some(value) = held(from) {
                    state.stack.insert(off, value);
                }
            }
            Op::Store(..) => {}
        }
    }
    if insn.syscall {
        state.put(0, None);
    }
}

/// `mov xd, xm`: 64-bit orr with xzr, unshifted.
fn is_mov(w: u32) -> bool {
    w & 0xffe0_ffe0 == 0xaa00_03e0
}

fn ends_block(flow: Flow) -> bool {
    matches!(
        flow,
        Flow::Jump(..) | Flow::JumpVia(_) | Flow::Return | Flow::Stop
    )
}

/// Straight-line fragment: its instructions before the first ret. Branching:
/// the registers one of its instructions writes, x30 included. Tail: its
/// instructions before `jump`, a br through `reg`.
enum Fragment {
    Linear(Vec<Step>),
    Branching(Vec<u8>),
    Tail {
        body: Vec<Step>,
        jump: Step,
        reg: u8,
    },
}

/// The code: `word` reads 4 bytes, `span` gives the bounded function holding
/// an address, `junctions` holds the destinations of direct branches.
struct Program<'p> {
    word: &'p dyn Fn(u64) -> Option<u32>,
    span: &'p dyn Fn(u64) -> Option<FnBound>,
    junctions: &'p HashSet<u64>,
}

impl Program<'_> {
    fn insn(&self, at: u64) -> Option<(u32, Insn)> {
        let w = (self.word)(at)?;
        let insn = decode(Arch::Aarch64, &w.to_le_bytes(), at, false).ok()?;
        Some((w, insn))
    }

    fn starts_block(&self, at: u64) -> bool {
        let start = (self.span)(at).is_some_and(|b| b.start == at);
        start || self.junctions.contains(&at)
    }

    fn fragment(&self, to: u64) -> Option<Fragment> {
        let bound = (self.span)(to).filter(|b| b.start == to)?;
        let short = |end: &u64| end.saturating_sub(to) <= FRAGMENT_MAX;
        let end = bound.end.filter(short)?;
        if let Some(tail) = self.tail(to, end) {
            return Some(tail);
        }
        let inside = |dest: u64| (to..end).contains(&dest);
        let (mut insns, mut written) = (Vec::new(), vec![LR]);
        let (mut linear, mut returns) = (true, false);
        for at in (to..end).step_by(4) {
            let (w, insn) = self.insn(at)?;
            match insn.flow {
                Flow::Next if !insn.syscall => {}
                Flow::Return => returns = true,
                Flow::Jump(dest, _) | Flow::Branch(dest, _) if inside(dest) => linear = false,
                _ => return None,
            }
            for op in &insn.ops {
                if let Op::Set(reg, _) | Op::Load(reg, _, _) = *op {
                    if reg <= LR && !written.contains(&reg) {
                        written.push(reg);
                    }
                }
            }
            insns.push((at, w, insn));
        }
        if !returns {
            return None;
        }
        if !linear {
            return Some(Fragment::Branching(written));
        }
        let first_ret = insns.iter().position(|(_, _, i)| i.flow == Flow::Return);
        insns.truncate(first_ret.unwrap_or(insns.len()));
        Some(Fragment::Linear(insns))
    }

    /// Instructions of flow Next from `to` up to a br through a register;
    /// what follows the br is not read.
    fn tail(&self, to: u64, end: u64) -> Option<Fragment> {
        let mut body = Vec::new();
        for at in (to..end).step_by(4) {
            let (w, insn) = self.insn(at)?;
            let flow = insn.flow;
            match flow {
                Flow::Next if !insn.syscall => body.push((at, w, insn)),
                Flow::JumpVia(Via::Reg(reg)) => {
                    let jump = (at, w, insn);
                    return Some(Fragment::Tail { body, jump, reg });
                }
                _ => return None,
            }
        }
        None
    }
}

/// Candidate: `mnemonic` at `call`, or at `jump` in the tail fragment `call`
/// reaches, jumps through `reg`, which holds `loaded`; `this`: the value of x0
/// at the jump; `via`: the fragment reported.
struct Hit {
    call: u64,
    mnemonic: String,
    reg: u8,
    loaded: Loaded,
    this: Option<Loaded>,
    via: Option<u64>,
    jump: Option<u64>,
}

fn jump_key(h: &Hit) -> Option<(u64, u64)> {
    h.jump.map(|j| (j, h.loaded.src.at))
}

fn cached<'f>(
    fragments: &'f mut HashMap<u64, Option<Fragment>>,
    program: &Program<'_>,
    to: u64,
) -> &'f Option<Fragment> {
    fragments.entry(to).or_insert_with(|| program.fragment(to))
}

struct Scanner<'p> {
    program: Program<'p>,
    slots: &'p [i64],
    fragments: HashMap<u64, Option<Fragment>>,
}

impl Scanner<'_> {
    /// `sites` sorted ascending. A br of a tail fragment whose load is that of
    /// a match at a bl is not counted again.
    fn scan(&mut self, sites: &[u64]) -> Vec<Hit> {
        let mut hits = Vec::new();
        let mut carried: Option<(u64, State)> = None;
        for &site in sites {
            let Some((w, insn)) = self.program.insn(site) else {
                continue;
            };
            let reg = match insn.flow {
                Flow::CallVia(Via::Reg(reg)) | Flow::JumpVia(Via::Reg(reg)) => Some(reg),
                Flow::Call(to, _) if self.is_tail(to) => None,
                _ => continue,
            };
            let (mut state, path) = self.block(site, carried.take());
            for (at, w, insn) in &path {
                self.exec(&mut state, *at, *w, insn);
            }
            let wanted = |l: &Loaded| self.slots.contains(&l.src.off);
            let loaded = reg.and_then(|r| state.get(r)).filter(wanted);
            if let (Some(reg), Some(loaded)) = (reg, loaded) {
                hits.push(Hit {
                    call: site,
                    mnemonic: insn.mnemonic.clone(),
                    reg,
                    loaded,
                    this: state.get(0),
                    via: loaded.via,
                    jump: None,
                });
            }
            hits.extend(self.exec(&mut state, site, w, &insn));
            carried = Some((site, state));
        }
        let jumped: HashSet<(u64, u64)> = hits.iter().filter_map(jump_key).collect();
        let repeated = |h: &Hit| h.jump.is_none() && jumped.contains(&(h.call, h.loaded.src.at));
        hits.retain(|h| !repeated(h));
        hits
    }

    fn is_tail(&mut self, to: u64) -> bool {
        let fragment = cached(&mut self.fragments, &self.program, to);
        matches!(fragment, Some(Fragment::Tail { .. }))
    }

    /// State at the start of the block that holds `site`, or just after
    /// `carried` when it is an earlier instruction of that block; then the
    /// instructions from there to `site` excluded.
    fn block(&self, site: u64, carried: Option<(u64, State)>) -> (State, Vec<Step>) {
        let mut path = Vec::new();
        let mut state = State::default();
        let mut at = site;
        while !self.program.starts_block(at) {
            let Some(prev) = at.checked_sub(4) else {
                break;
            };
            let Some((w, insn)) = self.program.insn(prev) else {
                break;
            };
            if ends_block(insn.flow) {
                break;
            }
            if let Some((_, held)) = carried.as_ref().filter(|(pc, _)| *pc == prev) {
                state = held.clone();
                break;
            }
            path.push((prev, w, insn));
            at = prev;
        }
        path.reverse();
        (state, path)
    }

    fn exec(&mut self, state: &mut State, at: u64, w: u32, insn: &Insn) -> Option<Hit> {
        step(state, at, w, insn, None);
        match insn.flow {
            Flow::Call(to, _) => self.enter(state, at, to),
            Flow::CallVia(_) => {
                state.call();
                None
            }
            _ => None,
        }
    }

    /// bl at `at` to `to`; a tail fragment there gives the match of its br.
    fn enter(&mut self, state: &mut State, at: u64, to: u64) -> Option<Hit> {
        let slots = self.slots;
        match cached(&mut self.fragments, &self.program, to) {
            Some(Fragment::Linear(insns)) => {
                for (pc, w, insn) in insns.iter() {
                    step(state, *pc, *w, insn, Some(to));
                }
                state.put(LR, None);
                None
            }
            Some(Fragment::Branching(written)) => {
                for &reg in written.iter() {
                    state.put(reg, None);
                }
                state.stack.clear();
                None
            }
            Some(Fragment::Tail { body, jump, reg }) => {
                for (pc, w, insn) in body.iter() {
                    step(state, *pc, *w, insn, Some(to));
                }
                let wanted = |l: &Loaded| slots.contains(&l.src.off);
                let found = state.get(*reg).filter(wanted);
                let this = state.get(0);
                state.call();
                let loaded = found?;
                Some(Hit {
                    call: at,
                    mnemonic: jump.2.mnemonic.clone(),
                    reg: *reg,
                    loaded,
                    this,
                    via: Some(to),
                    jump: Some(jump.0),
                })
            }
            None => {
                state.call();
                None
            }
        }
    }
}

/// The indirect calls of the ELF `bytes` that `elf` describes whose target was
/// loaded from a slot of `options`.
pub(super) fn run(
    bytes: &[u8],
    elf: &ElfReport,
    options: &VcallsOptions,
) -> Result<VcallsReport, String> {
    let unreadable = |e: object::read::Error| format!("unreadable ELF ({e})");
    let parsed = parse_elf(bytes).map_err(unreadable)?;
    let dynamic = parsed.dynamic.as_deref();
    let (symbols, local_symbols) = (&parsed.symbols, &parsed.local_symbols);
    let ctx = context(parsed.image, dynamic, symbols, local_symbols);
    if ctx.arch != Some(Arch::Aarch64) {
        return Err(format!("machine {}: AArch64 only", elf.machine));
    }
    let job = || {
        let bounds = code_bounds(&ctx.image, symbols, local_symbols);
        let (mut sites, mut junctions) = (Vec::new(), HashSet::new());
        let each = |pc, w| sweep(pc, w, &mut sites, &mut junctions);
        code_addresses(&ctx.image, &ctx.slots, symbols, local_symbols, each);
        let word = |at: u64| {
            let bytes = ctx.image.code_window(at)?.get(..4)?;
            Some(u32::from_le_bytes(bytes.try_into().ok()?))
        };
        let span = |at| bounds.bound(at);
        let callers = |fragments: &HashSet<u64>| {
            let mut calls: HashMap<u64, Vec<u64>> = HashMap::new();
            let each = |pc, w| {
                let Some((to, kind, _)) = branch(pc, w) else {
                    return;
                };
                if (kind == KIND_CALL || kind == KIND_JUMP) && fragments.contains(&to) {
                    calls.entry(to).or_default().push(pc);
                }
            };
            code_addresses(&ctx.image, &ctx.slots, symbols, local_symbols, each);
            calls
        };
        let program = Program {
            word: &word,
            span: &span,
            junctions: &junctions,
        };
        vcalls(&elf.path, program, sites, callers, options)
    };
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(job));
    outcome.map_err(|_| "panic during the search".to_string())
}

/// Words of the 0xd6/0xd7 class (br, blr, ret and their authenticated forms)
/// and bl go to `sites`; destinations of b, b.cond, cbz, cbnz, tbz, tbnz to
/// `junctions`.
fn sweep(pc: u64, w: u32, sites: &mut Vec<u64>, junctions: &mut HashSet<u64>) {
    if w & 0xfe00_0000 == 0xd600_0000 {
        sites.push(pc);
    } else if let Some((to, kind, _)) = branch(pc, w) {
        if kind == KIND_CALL {
            sites.push(pc);
        } else {
            junctions.insert(to);
        }
    }
}

/// `callers`: for fragment starts, the bl and b that reach them.
fn vcalls(
    elf: &str,
    program: Program<'_>,
    mut sites: Vec<u64>,
    callers: impl FnOnce(&HashSet<u64>) -> HashMap<u64, Vec<u64>>,
    options: &VcallsOptions,
) -> VcallsReport {
    sites.sort_unstable();
    sites.dedup();
    let span = program.span;
    if !options.functions.is_empty() {
        let starts = options.functions.iter().filter_map(|&at| span(at));
        let wanted: HashSet<u64> = starts.map(|b| b.start).collect();
        let inside = |at: &u64| span(*at).is_some_and(|b| wanted.contains(&b.start));
        sites.retain(inside);
    }
    let mut scanner = Scanner {
        program,
        slots: &options.slots,
        fragments: HashMap::new(),
    };
    let hits = scanner.scan(&sites);
    report(elf, hits, span, callers, options)
}

/// Totals and `functions` over every hit, `matches` cut at `max`, unshared
/// hits first.
fn report(
    elf: &str,
    hits: Vec<Hit>,
    span: &dyn Fn(u64) -> Option<FnBound>,
    callers: impl FnOnce(&HashSet<u64>) -> HashMap<u64, Vec<u64>>,
    options: &VcallsOptions,
) -> VcallsReport {
    let fragments: HashSet<u64> = hits.iter().filter_map(|h| h.via).collect();
    let mut fanin: HashMap<u64, usize> = HashMap::new();
    if !fragments.is_empty() {
        for (fragment, calls) in callers(&fragments) {
            let outside = calls.iter().filter_map(|&c| span(c));
            let distinct: HashSet<u64> = outside
                .map(|b| b.start)
                .filter(|&start| start != fragment)
                .collect();
            fanin.insert(fragment, distinct.len());
        }
    }
    let fanout = options.fragment_fanout;
    let callers_of = |h: &Hit| h.via.map(|v| fanin.get(&v).copied().unwrap_or(0));
    let shared = |h: &Hit| callers_of(h).is_some_and(|n| n > fanout);
    let mut counted: BTreeMap<u64, (FnBound, Vec<usize>)> = BTreeMap::new();
    for hit in &hits {
        let off = hit.loaded.src.off;
        let row = options.slots.iter().position(|&s| s == off);
        let (Some(bound), Some(row)) = (span(hit.call), row) else {
            continue;
        };
        let blank = || (bound, vec![0; options.slots.len()]);
        let entry = counted.entry(bound.start).or_insert_with(blank);
        entry.1[row] += 1;
    }
    let mut functions = Vec::new();
    for (bound, rows) in counted.into_values() {
        let mut counts = Vec::new();
        for (&slot, calls) in options.slots.iter().zip(rows) {
            if calls > 0 {
                let slot = signed_hex(slot);
                counts.push(VcallsCount { slot, calls });
            }
        }
        functions.push(VcallsFunction {
            fn_start: hex(bound.start),
            fn_end: bound.end.map(hex),
            bound: bound.source,
            counts,
        });
    }
    let matches_total = hits.len();
    let (own, common): (Vec<&Hit>, Vec<&Hit>) = hits.iter().partition(|h| !shared(*h));
    let mut matches = Vec::new();
    for hit in own.into_iter().chain(common).take(options.max) {
        let is_shared = shared(hit);
        let bound = span(hit.call);
        matches.push(VcallsMatch {
            fn_start: bound.map(|b| hex(b.start)),
            fn_end: bound.and_then(|b| b.end).map(hex),
            call_addr: hex(hit.call),
            jump_addr: hit.jump.map(hex),
            mnemonic: hit.mnemonic.clone(),
            target_reg: register(hit.reg),
            slot: signed_hex(hit.loaded.src.off),
            load_addr: hex(hit.loaded.src.at),
            via_fragment: hit.via.map(hex),
            load_in_fragment: hit.via.map(|v| hit.loaded.via == Some(v)),
            shared: is_shared,
            fragment_callers: if is_shared { callers_of(hit) } else { None },
            table_src: hit.loaded.table.map(rendered),
            self_src: hit.this.map(|l| rendered(l.src)),
        });
    }
    VcallsReport {
        elf: elf.to_string(),
        matches_total,
        functions_total: functions.len(),
        truncated: matches.len() < matches_total,
        functions,
        matches,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RET: u32 = 0xd65f03c0;
    const FRAGMENT: u64 = 0x2000;

    /// F1 [0x1000, 0x1014): direct load, x0 loaded from x19. F2 [0x1100,
    /// 0x1110): slot loaded by the fragment G. F3 [0x1200, 0x1218): slot
    /// spilled to the stack. F4 [0x1300, 0x131c): call to the long function H
    /// between load and blr. F5 [0x1400, 0x1418): blr on the fallthrough of a
    /// cbz, then on its destination. F6 [0x1500, 0x1510): copy then br.
    const PROGRAM: [(u64, u32, &str); 36] = [
        (0x1000, 0xf9400660, "ldr x0, [x19, #0x8]"),
        (0x1004, 0xf9400008, "ldr x8, [x0]"),
        (0x1008, 0xf9400d09, "ldr x9, [x8, #0x18]"),
        (0x100c, 0xd63f0120, "blr x9"),
        (0x1010, RET, "ret"),
        (0x1100, 0xf9400009, "ldr x9, [x0]"),
        (0x1104, 0x940003bf, "bl 0x2000"),
        (0x1108, 0xd63f0120, "blr x9"),
        (0x110c, RET, "ret"),
        (0x1200, 0xf9400008, "ldr x8, [x0]"),
        (0x1204, 0xf9400d09, "ldr x9, [x8, #0x18]"),
        (0x1208, 0xf90007e9, "str x9, [sp, #0x8]"),
        (0x120c, 0xf94007ea, "ldr x10, [sp, #0x8]"),
        (0x1210, 0xd63f0140, "blr x10"),
        (0x1214, RET, "ret"),
        (0x1300, 0xf9400008, "ldr x8, [x0]"),
        (0x1304, 0xf9400d09, "ldr x9, [x8, #0x18]"),
        (0x1308, 0xf9400d13, "ldr x19, [x8, #0x18]"),
        (0x130c, 0x9400073d, "bl 0x3000"),
        (0x1310, 0xd63f0120, "blr x9"),
        (0x1314, 0xd63f0260, "blr x19"),
        (0x1318, RET, "ret"),
        (0x1400, 0xf9400008, "ldr x8, [x0]"),
        (0x1404, 0xf9400d13, "ldr x19, [x8, #0x18]"),
        (0x1408, 0xb4000041, "cbz x1, 0x1410"),
        (0x140c, 0xd63f0260, "blr x19"),
        (0x1410, 0xd63f0260, "blr x19"),
        (0x1414, RET, "ret"),
        (0x1500, 0xf9400008, "ldr x8, [x0]"),
        (0x1504, 0xf9401109, "ldr x9, [x8, #0x20]"),
        (0x1508, 0xaa0903eb, "mov x11, x9"),
        (0x150c, 0xd61f0160, "br x11"),
        (0x2000, 0xf940092a, "ldr x10, [x9, #0x10]"),
        (0x2004, 0xf9401129, "ldr x9, [x9, #0x20]"),
        (0x2008, RET, "ret"),
        (0x3000, RET, "ret"),
    ];

    /// G [0x2000, 0x200c) is a fragment; H [0x3000, 0x3100) is too long.
    const BOUNDS: [(u64, u64); 8] = [
        (0x1000, 0x1014),
        (0x1100, 0x1110),
        (0x1200, 0x1218),
        (0x1300, 0x131c),
        (0x1400, 0x1418),
        (0x1500, 0x1510),
        (FRAGMENT, 0x200c),
        (0x3000, 0x3100),
    ];

    /// T1 [0x4000, 0x4010): slot loaded, then bl to the tail fragment J1.
    /// T2 [0x4100, 0x410c): bl to J2, which loads the slot itself. T3 [0x4200,
    /// 0x4218): unrequested slot through J1, then blr on a scratch register.
    /// T4 [0x4300, 0x4310): bl to K1, which calls before its br. T5 [0x4400,
    /// 0x4410): bl to K2, longer than 64 bytes.
    const TAIL_PROGRAM: [(u64, u32, &str); 29] = [
        (0x4000, 0xf9400008, "ldr x8, [x0]"),
        (0x4004, 0xf9400d09, "ldr x9, [x8, #0x18]"),
        (0x4008, 0x940003fe, "bl 0x5000"),
        (0x400c, RET, "ret"),
        (0x4100, 0xf9400008, "ldr x8, [x0]"),
        (0x4104, 0x940003ff, "bl 0x5100"),
        (0x4108, RET, "ret"),
        (0x4200, 0xf9400008, "ldr x8, [x0]"),
        (0x4204, 0xf9401509, "ldr x9, [x8, #0x28]"),
        (0x4208, 0xf9400d0a, "ldr x10, [x8, #0x18]"),
        (0x420c, 0x9400037d, "bl 0x5000"),
        (0x4210, 0xd63f0140, "blr x10"),
        (0x4214, RET, "ret"),
        (0x4300, 0xf9400008, "ldr x8, [x0]"),
        (0x4304, 0xf9400d09, "ldr x9, [x8, #0x18]"),
        (0x4308, 0x940003be, "bl 0x5200"),
        (0x430c, RET, "ret"),
        (0x4400, 0xf9400008, "ldr x8, [x0]"),
        (0x4404, 0xf9400d09, "ldr x9, [x8, #0x18]"),
        (0x4408, 0x940003be, "bl 0x5300"),
        (0x440c, RET, "ret"),
        (0x5000, 0xaa1503e1, "mov x1, x21"),
        (0x5004, 0xd61f0120, "br x9"),
        (0x5100, 0xf9400d09, "ldr x9, [x8, #0x18]"),
        (0x5104, 0xd61f0120, "br x9"),
        (0x5200, 0x97ffff80, "bl 0x5000"),
        (0x5204, 0xd61f0120, "br x9"),
        (0x5300, 0xaa1503e1, "mov x1, x21"),
        (0x5304, 0xd61f0120, "br x9"),
    ];

    /// J1 [0x5000, 0x5008), J2 [0x5100, 0x5108), K1 [0x5200, 0x5208), K2
    /// [0x5300, 0x5348).
    const TAIL_BOUNDS: [(u64, u64); 9] = [
        (0x4000, 0x4010),
        (0x4100, 0x410c),
        (0x4200, 0x4218),
        (0x4300, 0x4310),
        (0x4400, 0x4410),
        (0x5000, 0x5008),
        (0x5100, 0x5108),
        (0x5200, 0x5208),
        (0x5300, 0x5348),
    ];

    type Code = [(u64, u32, &'static str)];

    fn span_in(bounds: &[(u64, u64)], at: u64) -> Option<FnBound> {
        let inside = |b: &&(u64, u64)| (b.0..b.1).contains(&at);
        let &(start, end) = bounds.iter().find(inside)?;
        Some(FnBound {
            start,
            end: Some(end),
            source: "eh_frame",
        })
    }

    fn word_in(code: &Code, at: u64) -> Option<u32> {
        code.iter().find(|p| p.0 == at).map(|p| p.1)
    }

    fn span(at: u64) -> Option<FnBound> {
        span_in(&BOUNDS, at)
    }

    fn word(at: u64) -> Option<u32> {
        word_in(&PROGRAM, at)
    }

    fn scanned(
        code: &Code,
        bounds: &[(u64, u64)],
        slots: &[i64],
        tune: impl FnOnce(&mut VcallsOptions),
    ) -> VcallsReport {
        let mut options = VcallsOptions {
            slots: slots.to_vec(),
            ..VcallsOptions::default()
        };
        tune(&mut options);
        let (mut sites, mut junctions) = (Vec::new(), HashSet::new());
        for &(pc, w, _) in code {
            sweep(pc, w, &mut sites, &mut junctions);
        }
        let callers = |fragments: &HashSet<u64>| {
            let mut calls: HashMap<u64, Vec<u64>> = HashMap::new();
            for &(pc, w, _) in code {
                if let Some((to, KIND_CALL | KIND_JUMP, _)) = branch(pc, w) {
                    if fragments.contains(&to) {
                        calls.entry(to).or_default().push(pc);
                    }
                }
            }
            calls
        };
        let word = |at| word_in(code, at);
        let span = |at| span_in(bounds, at);
        let program = Program {
            word: &word,
            span: &span,
            junctions: &junctions,
        };
        vcalls("lib/arm64-v8a/libt.so", program, sites, callers, &options)
    }

    fn searched(slots: &[i64], tune: impl FnOnce(&mut VcallsOptions)) -> VcallsReport {
        scanned(&PROGRAM, &BOUNDS, slots, tune)
    }

    fn tail_searched(slots: &[i64], tune: impl FnOnce(&mut VcallsOptions)) -> VcallsReport {
        scanned(&TAIL_PROGRAM, &TAIL_BOUNDS, slots, tune)
    }

    fn row(m: &VcallsMatch) -> (&str, &str, &str, &str, Option<&str>) {
        let via = m.via_fragment.as_deref();
        (&m.call_addr, &m.target_reg, &m.slot, &m.load_addr, via)
    }

    fn calls(r: &VcallsReport) -> Vec<&str> {
        r.matches.iter().map(|m| m.call_addr.as_str()).collect()
    }

    fn starts(r: &VcallsReport) -> Vec<&str> {
        r.functions.iter().map(|f| f.fn_start.as_str()).collect()
    }

    fn at<'r>(r: &'r VcallsReport, call: &str) -> Option<&'r VcallsMatch> {
        r.matches.iter().find(|m| m.call_addr == call)
    }

    fn source(s: Option<&VcallsSource>) -> Option<(&str, &str, &str)> {
        let s = s?;
        Some((s.insn_addr.as_str(), s.base.as_str(), s.off.as_str()))
    }

    fn table(m: &VcallsMatch) -> Option<(&str, &str, &str)> {
        source(m.table_src.as_ref())
    }

    fn this(m: &VcallsMatch) -> Option<(&str, &str, &str)> {
        source(m.self_src.as_ref())
    }

    #[test]
    fn a_slot_loaded_then_called_is_a_match_with_its_table_and_self_sources() {
        let found = searched(&[0x18, 0x20], |_| {});
        let m = at(&found, "0x100c").expect("0x100c");
        assert_eq!(row(m), ("0x100c", "x9", "0x18", "0x1008", None));
        assert_eq!(m.mnemonic, "blr");
        assert_eq!(table(m), Some(("0x1004", "x0", "0x0")));
        assert_eq!(this(m), Some(("0x1000", "x19", "0x8")));
        assert_eq!(m.fn_start.as_deref(), Some("0x1000"));
        assert_eq!(m.fn_end.as_deref(), Some("0x1014"));
        assert!(!m.shared);
    }

    #[test]
    fn a_slot_loaded_by_a_fragment_is_applied_to_its_caller() {
        let found = searched(&[0x18, 0x20], |_| {});
        let m = at(&found, "0x1108").expect("0x1108");
        assert_eq!(row(m), ("0x1108", "x9", "0x20", "0x2004", Some("0x2000")));
        assert_eq!(table(m), Some(("0x1100", "x0", "0x0")));
        assert_eq!(this(m), None);
        assert!(!m.shared && m.fragment_callers.is_none());
        assert_eq!(m.jump_addr, None);
        assert_eq!(m.load_in_fragment, Some(true));
    }

    #[test]
    fn a_slot_spilled_to_the_stack_and_reloaded_keeps_its_load() {
        let found = searched(&[0x18], |_| {});
        let m = at(&found, "0x1210").expect("0x1210");
        assert_eq!(row(m), ("0x1210", "x10", "0x18", "0x1204", None));
        assert_eq!(table(m), Some(("0x1200", "x0", "0x0")));
    }

    #[test]
    fn a_call_kills_scratch_registers_but_not_callee_saved_ones() {
        let found = searched(&[0x18], |_| {});
        assert!(at(&found, "0x1310").is_none());
        let m = at(&found, "0x1314").expect("0x1314");
        assert_eq!(row(m), ("0x1314", "x19", "0x18", "0x1308", None));
        assert_eq!(table(m), Some(("0x1300", "x0", "0x0")));
    }

    #[test]
    fn a_junction_resets_the_state_and_a_fallthrough_keeps_it() {
        let found = searched(&[0x18], |_| {});
        let m = at(&found, "0x140c").expect("0x140c");
        assert_eq!(row(m), ("0x140c", "x19", "0x18", "0x1404", None));
        assert!(at(&found, "0x1410").is_none());
    }

    #[test]
    fn a_copied_slot_reached_by_br_is_a_match() {
        let found = searched(&[0x20], |_| {});
        let m = at(&found, "0x150c").expect("0x150c");
        assert_eq!(row(m), ("0x150c", "x11", "0x20", "0x1504", None));
        assert_eq!(m.mnemonic, "br");
    }

    #[test]
    fn a_slot_loaded_by_the_caller_and_jumped_to_by_a_tail_fragment_is_a_match() {
        let found = tail_searched(&[0x18, 0x20], |_| {});
        let m = at(&found, "0x4008").expect("0x4008");
        assert_eq!(row(m), ("0x4008", "x9", "0x18", "0x4004", Some("0x5000")));
        assert_eq!(m.jump_addr.as_deref(), Some("0x5004"));
        assert_eq!(m.mnemonic, "br");
        assert_eq!(m.load_in_fragment, Some(false));
        assert_eq!(table(m), Some(("0x4000", "x0", "0x0")));
        assert_eq!(m.fn_start.as_deref(), Some("0x4000"));
        assert_eq!(starts(&found), ["0x4000", "0x4100"]);
    }

    #[test]
    fn a_slot_loaded_in_the_tail_fragment_itself_is_marked_so() {
        let found = tail_searched(&[0x18], |_| {});
        let m = at(&found, "0x4104").expect("0x4104");
        assert_eq!(row(m), ("0x4104", "x9", "0x18", "0x5100", Some("0x5100")));
        assert_eq!(m.jump_addr.as_deref(), Some("0x5104"));
        assert_eq!(m.load_in_fragment, Some(true));
        assert_eq!(table(m), Some(("0x4100", "x0", "0x0")));
        assert_eq!(m.fn_start.as_deref(), Some("0x4100"));
    }

    #[test]
    fn an_unrequested_slot_through_a_tail_fragment_is_no_match_and_kills_scratch() {
        let found = tail_searched(&[0x18, 0x20], |_| {});
        assert!(at(&found, "0x420c").is_none());
        assert!(at(&found, "0x4210").is_none());
    }

    #[test]
    fn the_br_of_a_tail_fragment_is_not_counted_twice() {
        let found = tail_searched(&[0x18], |_| {});
        assert_eq!(calls(&found), ["0x4008", "0x4104"]);
        assert_eq!((found.matches_total, found.functions_total), (2, 2));
        assert!(at(&found, "0x5104").is_none());
        assert!(at(&found, "0x5004").is_none());
    }

    #[test]
    fn a_call_or_more_than_64_bytes_before_the_br_is_no_tail_fragment() {
        let found = tail_searched(&[0x18], |_| {});
        assert!(at(&found, "0x4308").is_none());
        assert!(at(&found, "0x4408").is_none());
        let word = |at| word_in(&TAIL_PROGRAM, at);
        let span = |at| span_in(&TAIL_BOUNDS, at);
        let junctions = HashSet::new();
        let program = Program {
            word: &word,
            span: &span,
            junctions: &junctions,
        };
        let tail = program.fragment(0x5000);
        assert!(matches!(tail, Some(Fragment::Tail { .. })));
        assert!(program.fragment(0x5200).is_none());
        assert!(program.fragment(0x5300).is_none());
    }

    #[test]
    fn a_tail_fragment_match_follows_the_fanout_of_its_fragment() {
        let found = tail_searched(&[0x18], |o| o.fragment_fanout = 2);
        let last = found.matches.last().expect("matches");
        assert_eq!(last.call_addr, "0x4008");
        assert!(last.shared);
        assert_eq!(last.fragment_callers, Some(3));
    }

    #[test]
    fn matches_are_sorted_and_functions_count_each_requested_slot() {
        let found = searched(&[0x18, 0x20], |_| {});
        let expected = ["0x100c", "0x1108", "0x1210", "0x1314", "0x140c", "0x150c"];
        assert_eq!(calls(&found), expected);
        assert_eq!((found.matches_total, found.functions_total), (6, 6));
        assert!(!found.truncated);
        let pair = |c: &VcallsCount| (c.slot.clone(), c.calls);
        let counts = |f: &VcallsFunction| f.counts.iter().map(pair).collect::<Vec<_>>();
        let f2 = &found.functions[1];
        assert_eq!((f2.fn_start.as_str(), f2.bound), ("0x1100", "eh_frame"));
        assert_eq!(counts(f2), vec![("0x20".to_string(), 1)]);
        assert_eq!(counts(&found.functions[0]), vec![("0x18".to_string(), 1)]);
        assert_eq!(found.elf, "lib/arm64-v8a/libt.so");
    }

    #[test]
    fn an_unrequested_slot_is_not_a_match() {
        let found = searched(&[0x18], |_| {});
        assert!(at(&found, "0x1108").is_none());
        assert!(at(&found, "0x150c").is_none());
        assert_eq!(found.matches_total, 4);
    }

    #[test]
    fn the_in_filter_keeps_the_functions_that_contain_an_address() {
        let found = searched(&[0x18, 0x20], |o| o.functions = vec![0x1104, 0x9000]);
        assert_eq!(calls(&found), ["0x1108"]);
        assert_eq!((found.matches_total, found.functions_total), (1, 1));
    }

    #[test]
    fn the_cap_keeps_exact_totals_and_every_function() {
        let found = searched(&[0x18, 0x20], |o| o.max = 2);
        assert_eq!(found.matches.len(), 2);
        assert!(found.truncated);
        assert_eq!((found.matches_total, found.functions_total), (6, 6));
        assert_eq!(found.functions.len(), 6);
    }

    #[test]
    fn a_fragment_with_more_callers_than_the_fanout_is_shared_and_listed_last() {
        let found = searched(&[0x18, 0x20], |o| o.fragment_fanout = 0);
        let last = found.matches.last().expect("matches");
        assert_eq!(last.call_addr, "0x1108");
        assert!(last.shared);
        assert_eq!(last.fragment_callers, Some(1));
        assert_eq!(found.matches_total, 6);
        let json = serde_json::to_value(last).unwrap();
        assert_eq!(json["shared"], true);
        assert_eq!(json["fragment_callers"], 1);
    }

    #[test]
    fn only_a_short_callee_ending_in_ret_is_a_fragment() {
        let junctions = HashSet::new();
        let program = Program {
            word: &word,
            span: &span,
            junctions: &junctions,
        };
        let Some(Fragment::Linear(insns)) = program.fragment(FRAGMENT) else {
            panic!("0x2000 is a straight-line fragment");
        };
        let starts: Vec<u64> = insns.iter().map(|(at, _, _)| *at).collect();
        assert_eq!(starts, [0x2000, 0x2004]);
        assert!(program.fragment(0x3000).is_none());
        assert!(program.fragment(0x2004).is_none());
    }

    #[test]
    fn json_leaves_out_absent_sources_and_fragment() {
        let found = searched(&[0x18], |_| {});
        let json = serde_json::to_value(&found).unwrap();
        let first = &json["matches"][0];
        assert!(first.get("via_fragment").is_none());
        assert!(first.get("fragment_callers").is_none());
        assert!(first.get("jump_addr").is_none());
        assert!(first.get("load_in_fragment").is_none());
        assert_eq!(first["self_src"]["base"], "x19");
        let spilled = &json["matches"][1];
        assert!(spilled.get("self_src").is_none());
        assert_eq!(spilled["table_src"]["insn_addr"], "0x1200");
        assert_eq!(json["functions"][0]["counts"][0]["calls"], 1);
    }

    #[test]
    fn legend_defines_every_vcalls_label() {
        let legend = super::super::legend();
        let labels = [
            "VCALLS (vcalls[])",
            "matches_total",
            "functions_total",
            "truncated",
            "functions[]",
            "counts[]",
            "matches[]",
            "call_addr",
            "jump_addr",
            "load_in_fragment",
            "tail fragment",
            "mnemonic",
            "target_reg",
            "slot",
            "load_addr",
            "via_fragment",
            "shared",
            "fragment_callers",
            "table_src",
            "self_src",
            "insn_addr, base, off",
            "junction",
            "fragment",
            "--native-vcalls-slot",
            "--native-vcalls-in",
            "--native-vcalls-max",
            "--native-vcalls-fragment-fanout",
        ];
        for label in labels {
            assert!(legend.contains(label), "{label}");
        }
    }
}
