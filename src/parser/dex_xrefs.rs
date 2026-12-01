//! `--dex-xrefs`: the bytecode sites, in every DEX of an APK or in a raw DEX,
//! that reference a requested method, virtual and interface dispatch included,
//! or a string. Nothing is executed. Labels defined in [`legend`].

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use serde::Serialize;

use crate::model::DexOrigin;
use crate::parser::dex::descriptor_of;
use crate::parser::dex_facade::{DexBin, DexClass};
use crate::parser::disasm::operand_index;
use crate::parser::source::Source;

pub const DEFAULT_DEX_XREFS_MAX: usize = 2000;

pub const MATCH_EXACT: &str = "exact";
pub const MATCH_SUPERCLASS: &str = "via_superclass";
pub const MATCH_SUBCLASS: &str = "via_subclass";
pub const MATCH_INTERFACE: &str = "via_interface";
pub const MATCH_STRING: &str = "string";
const KIND_METHOD: &str = "method";
const KIND_STRING: &str = "string";

/// `Lcls;->name` or `Lcls;->name(params)return`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodTarget {
    pub text: String,
    pub class: String,
    pub name: String,
    pub descriptor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexXrefsOptions {
    pub methods: Vec<MethodTarget>,
    pub strings: Vec<String>,
    pub hierarchy: bool,
    pub max: usize,
}

impl Default for DexXrefsOptions {
    fn default() -> Self {
        DexXrefsOptions {
            methods: Vec::new(),
            strings: Vec::new(),
            hierarchy: false,
            max: DEFAULT_DEX_XREFS_MAX,
        }
    }
}

/// Same forms and checks as `--callgraph`.
pub fn parse_method_target(text: &str) -> Result<MethodTarget, String> {
    const FORMS: &str = "expected `Lcom/x/Y;->name(params)return` or `Lcom/x/Y;->name`";
    let Some((class, rest)) = text.split_once("->") else {
        return Err(format!("{text:?}: no `->`, {FORMS}"));
    };
    let class_ok = (class.starts_with('L') && class.ends_with(';') && class.len() > 2)
        || (class.starts_with('[') && class.len() > 1);
    if !class_ok {
        let why = format!("{text:?}: class `{class}` is not a Dalvik descriptor, {FORMS}");
        return Err(why);
    }
    let (name, descriptor) = match rest.find('(') {
        Some(at) => (&rest[..at], Some(&rest[at..])),
        None => (rest, None),
    };
    if name.is_empty() {
        return Err(format!("{text:?}: empty method name, {FORMS}"));
    }
    if let Some(d) = descriptor {
        if !d.contains(')') || d.ends_with(')') {
            return Err(format!("{text:?}: incomplete descriptor `{d}`, {FORMS}"));
        }
    }
    Ok(MethodTarget {
        text: text.to_string(),
        class: class.to_string(),
        name: name.to_string(),
        descriptor: descriptor.map(str::to_string),
    })
}

/// Non-empty substrings; duplicates removed.
pub fn parse_string_targets(items: &[String]) -> Result<Vec<String>, String> {
    let mut found: Vec<String> = Vec::new();
    for item in items {
        if item.is_empty() {
            return Err(format!("element {item:?}: empty substring"));
        }
        if !found.contains(item) {
            found.push(item.clone());
        }
    }
    Ok(found)
}

#[derive(Debug, Clone, Serialize)]
pub struct DexXrefsReport {
    pub input: String,
    pub dexes: Vec<DexOrigin>,
    pub classes_skipped: usize,
    pub methods_undecoded: usize,
    pub errors: Vec<String>,
    pub targets: Vec<TargetRefs>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetRefs {
    pub kind: &'static str,
    pub target: String,
    pub refs_total: usize,
    pub truncated: bool,
    pub refs: Vec<XrefSite>,
}

#[derive(Debug, Clone, Serialize)]
pub struct XrefSite {
    pub dex: String,
    pub dex_sha256: String,
    pub class: String,
    pub method: String,
    pub offset: u64,
    pub opcode: String,
    #[serde(rename = "match")]
    pub matched: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referenced: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// A `method_ids` entry as an invoke-* names it, exact descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Called {
    class: String,
    name: String,
    descriptor: String,
}

impl Called {
    fn text(&self) -> String {
        format!("{}->{}{}", self.class, self.name, self.descriptor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Reference {
    Method(Called),
    Str(String),
}

/// An instruction of `method` in `class`, from the DEX of index `dex` in read
/// order.
#[derive(Debug, Clone)]
struct Site {
    dex: usize,
    class: String,
    method: String,
    offset: u64,
    opcode: String,
    reference: Reference,
}

/// Superclass and declared interfaces of each class defined by a DEX read;
/// the first DEX read that defines a class wins.
#[derive(Debug, Default)]
struct Hierarchy {
    supers: HashMap<String, String>,
    interfaces: HashMap<String, Vec<String>>,
}

impl Hierarchy {
    /// Nearest first, cycles cut.
    fn superclasses(&self, class: &str) -> Vec<&str> {
        let mut chain = Vec::new();
        let mut at = class;
        while let Some(sup) = self.supers.get(at) {
            if sup == class || chain.contains(&sup.as_str()) {
                break;
            }
            chain.push(sup.as_str());
            at = sup.as_str();
        }
        chain
    }

    /// Declared by `class` or by one of its superclasses, and the interfaces
    /// those extend.
    fn interfaces_of(&self, class: &str) -> HashSet<&str> {
        let own = self.interfaces.get(class).into_iter().flatten();
        let supers = self.superclasses(class);
        let declared = |c: &&str| self.interfaces.get(*c);
        let inherited = supers.iter().filter_map(declared).flatten();
        let mut pending: Vec<&str> = own.chain(inherited).map(String::as_str).collect();
        let mut found = HashSet::new();
        while let Some(interface) = pending.pop() {
            if found.insert(interface) {
                if let Some(next) = self.interfaces.get(interface) {
                    pending.extend(next.iter().map(String::as_str));
                }
            }
        }
        found
    }

    /// How `referenced` relates to `target`, two distinct classes.
    fn relation(&self, target: &str, referenced: &str) -> Option<&'static str> {
        if self.superclasses(target).contains(&referenced) {
            return Some(MATCH_SUPERCLASS);
        }
        if self.interfaces_of(target).contains(referenced) {
            return Some(MATCH_INTERFACE);
        }
        let below = self.superclasses(referenced).contains(&target)
            || self.interfaces_of(referenced).contains(target);
        below.then_some(MATCH_SUBCLASS)
    }
}

#[derive(Debug, Default)]
struct Scan {
    sites: Vec<Site>,
    hierarchy: Hierarchy,
    classes_skipped: usize,
    methods_undecoded: usize,
    errors: Vec<String>,
}

impl Scan {
    /// Records the hierarchy of `bin` and its sites that may match `options`.
    fn dex(&mut self, bin: &DexBin, dex: usize, label: &str, options: &DexXrefsOptions) {
        let names: HashSet<&str> = options.methods.iter().map(|m| m.name.as_str()).collect();
        let needles: Vec<String> = options.strings.iter().map(|s| s.to_lowercase()).collect();
        for class in bin.classes() {
            let class = match class {
                Ok(class) => class,
                Err(e) => {
                    tracing::warn!(dex = %label, error = %e, "skip unreadable class");
                    self.classes_skipped += 1;
                    continue;
                }
            };
            self.add_class(bin, &class, label);
            for method in &class.methods {
                let Some(code) = &method.code else {
                    continue;
                };
                let instructions = match dex_bytecode::decode_all(code.insns, 0) {
                    Ok(instructions) => instructions,
                    Err(e) => {
                        let class = class.descriptor;
                        let method = method.name;
                        tracing::warn!(%class, %method, error = %e, "decode failed");
                        self.methods_undecoded += 1;
                        continue;
                    }
                };
                let owner = format!("{}{}", method.name, descriptor_of(method));
                for ins in &instructions {
                    let Some(reference) = reference(bin, ins, &names, &needles) else {
                        continue;
                    };
                    self.sites.push(Site {
                        dex,
                        class: class.descriptor.to_string(),
                        method: owner.clone(),
                        offset: u64::from(ins.offset),
                        opcode: ins.mnemonic().to_string(),
                        reference,
                    });
                }
            }
        }
    }

    fn add_class(&mut self, bin: &DexBin, class: &DexClass<'_>, label: &str) {
        let name = class.descriptor;
        if let Some(sup) = class.superclass {
            let entry = self.hierarchy.supers.entry(name.to_string());
            entry.or_insert_with(|| sup.to_string());
        }
        match bin.interfaces(class) {
            Ok(list) if !list.is_empty() => {
                let entry = self.hierarchy.interfaces.entry(name.to_string());
                entry.or_insert(list);
            }
            Ok(_) => {}
            Err(e) => {
                let why = format!("{label}: {name}: unreadable interfaces ({e:#})");
                self.errors.push(why);
            }
        }
    }
}

/// The method of an invoke-* whose name is one of `names`, or the string of a
/// const-string that contains one of `needles`, lowercase.
fn reference(
    bin: &DexBin,
    ins: &dex_bytecode::Instruction,
    names: &HashSet<&str>,
    needles: &[String],
) -> Option<Reference> {
    let mnemonic = ins.mnemonic();
    if mnemonic.starts_with("invoke-") && !names.is_empty() {
        let idx = u32::try_from(operand_index(ins, "method@")?).ok()?;
        let item = bin.method_item(idx)?;
        if !names.contains(item.name) {
            return None;
        }
        let called = Called {
            class: item.class.to_string(),
            name: item.name.to_string(),
            descriptor: bin.method_descriptor(idx)?,
        };
        return Some(Reference::Method(called));
    }
    if mnemonic.starts_with("const-string") && !needles.is_empty() {
        let idx = u32::try_from(operand_index(ins, "string@")?).ok()?;
        let value = bin.string(idx)?;
        let lower = value.to_lowercase();
        if !needles.iter().any(|n| lower.contains(n.as_str())) {
            return None;
        }
        return Some(Reference::Str(value.to_string()));
    }
    None
}

/// Entry point: an APK or a raw DEX, recognised by content.
pub fn run(input: impl Into<Source>, options: &DexXrefsOptions) -> Result<DexXrefsReport> {
    let input = input.into();
    let blobs = crate::parser::dex_inputs(&input)?;
    let mut scan = Scan::default();
    let mut dexes = Vec::new();
    for blob in &blobs {
        match DexBin::from_bytes(&blob.bytes, &blob.name) {
            Ok(bin) => {
                scan.dex(&bin, dexes.len(), &blob.name, options);
                dexes.push(blob.origin());
            }
            Err(e) => scan.errors.push(format!("{}: {e:#}", blob.name)),
        }
    }
    let targets = collect(&scan, &dexes, options);
    Ok(DexXrefsReport {
        input: input.to_string(),
        dexes,
        classes_skipped: scan.classes_skipped,
        methods_undecoded: scan.methods_undecoded,
        errors: scan.errors,
        targets,
    })
}

/// Method targets first, in the order given, then string targets.
fn collect(scan: &Scan, dexes: &[DexOrigin], options: &DexXrefsOptions) -> Vec<TargetRefs> {
    let mut targets = Vec::new();
    for target in &options.methods {
        let matched = scan.sites.iter().filter_map(|site| {
            let Reference::Method(called) = &site.reference else {
                return None;
            };
            let how = method_match(target, site, &scan.hierarchy, options.hierarchy)?;
            Some((site, how, Some(called.text()), None))
        });
        let found = refs(KIND_METHOD, &target.text, matched, dexes, options.max);
        targets.push(found);
    }
    for needle in &options.strings {
        let lower = needle.to_lowercase();
        let matched = scan.sites.iter().filter_map(|site| {
            let Reference::Str(value) = &site.reference else {
                return None;
            };
            if !value.to_lowercase().contains(&lower) {
                return None;
            }
            Some((site, MATCH_STRING, None, Some(value.clone())))
        });
        let found = refs(KIND_STRING, needle, matched, dexes, options.max);
        targets.push(found);
    }
    targets
}

/// invoke-direct never matches through the hierarchy: constructors and private
/// methods are not dispatched.
fn method_match(
    target: &MethodTarget,
    site: &Site,
    hierarchy: &Hierarchy,
    follow: bool,
) -> Option<&'static str> {
    let Reference::Method(called) = &site.reference else {
        return None;
    };
    let wanted = target.descriptor.as_deref();
    let other = wanted.is_some_and(|d| d != called.descriptor);
    if called.name != target.name || other {
        return None;
    }
    if called.class == target.class {
        return Some(MATCH_EXACT);
    }
    if !follow || site.opcode.starts_with("invoke-direct") {
        return None;
    }
    hierarchy.relation(&target.class, &called.class)
}

type Matched<'s> = (&'s Site, &'static str, Option<String>, Option<String>);

fn refs<'s>(
    kind: &'static str,
    target: &str,
    matched: impl Iterator<Item = Matched<'s>>,
    dexes: &[DexOrigin],
    max: usize,
) -> TargetRefs {
    let mut refs = Vec::new();
    let mut total = 0;
    for (site, how, referenced, value) in matched {
        total += 1;
        if refs.len() >= max {
            continue;
        }
        let Some(origin) = dexes.get(site.dex) else {
            continue;
        };
        refs.push(XrefSite {
            dex: origin.dex.clone(),
            dex_sha256: origin.dex_sha256.clone(),
            class: site.class.clone(),
            method: site.method.clone(),
            offset: site.offset,
            opcode: site.opcode.clone(),
            matched: how,
            referenced,
            value,
        });
    }
    TargetRefs {
        kind,
        target: target.to_string(),
        refs_total: total,
        truncated: refs.len() < total,
        refs,
    }
}

/// Text rendering: the DEX header of `--disasm`, then one block per target.
pub fn render(r: &DexXrefsReport) -> String {
    let mut s = String::new();
    for d in &r.dexes {
        s.push_str(&format!("; dex {} {}\n", d.dex, d.dex_sha256));
    }
    for t in &r.targets {
        let more = if t.truncated { " (truncated)" } else { "" };
        let (kind, target, total) = (t.kind, &t.target, t.refs_total);
        let header = format!("\n== {kind} {target}  refs {total}{more} ==\n");
        s.push_str(&header);
        for x in &t.refs {
            let what = match (&x.referenced, &x.value) {
                (Some(referenced), _) => referenced.clone(),
                (None, Some(value)) => format!("{value:?}"),
                (None, None) => String::new(),
            };
            let place = format!("{}->{}", x.class, x.method);
            let (dex, offset, opcode, how) = (&x.dex, x.offset, &x.opcode, x.matched);
            let line = format!("  {dex}  {place}  {offset:04x}  {opcode}  {how}  {what}\n");
            s.push_str(&line);
        }
    }
    if r.classes_skipped > 0 || r.methods_undecoded > 0 {
        let (classes, methods) = (r.classes_skipped, r.methods_undecoded);
        let line = format!("\nunreadable classes {classes}  undecoded methods {methods}\n");
        s.push_str(&line);
    }
    for e in &r.errors {
        s.push_str(&format!("error: {e}\n"));
    }
    s
}

/// `--dex-xrefs --legend`.
pub fn legend() -> String {
    "\
== DEX cross-references (--dex-xrefs) — legend ==

WHAT IT IS: the bytecode sites, in every DEX read, that reference a requested
method or a string. Nothing is executed. --callgraph follows neither virtual nor
interface dispatch; --disasm needs the classes to be chosen first.

INPUT
  An APK (every classes*.dex entry), the base APK of an XAPK, or a raw DEX,
  recognised by content, never by extension. A DEX that cannot be opened is
  listed in errors and the others are read.

TARGETS (at least one)
  --dex-xrefs-method    `Lcls;->name` or `Lcls;->name(params)return`,
                        repeatable, same forms as --callgraph. With a
                        descriptor, it must equal the exact descriptor of the
                        referenced method_id (full parameter types, as the
                        method header of --disasm writes them); without one,
                        any descriptor matches, here and through the
                        hierarchy.
  --dex-xrefs-string    Substring, repeatable, compared to the value of every
                        const-string and const-string/jumbo after lowercasing
                        both sides, as --strings.
  --dex-xrefs-hierarchy Also keep the invoke-* sites, invoke-direct and its
                        /range form excepted, whose method_id has the target's
                        name and descriptor but names another class related to
                        the target class (see via_superclass, via_subclass,
                        via_interface).
  --dex-xrefs-max       Cap on the refs rendered per target, default 2000;
                        refs_total stays exact.
  hierarchy             Built from the class_def_item of every DEX read, after
                        all of them are read: superclass_idx and interfaces_off.
                        A class defined by several DEX takes the superclass and
                        interfaces of the first one read.

REPORT
  input                 Input as given; for an XAPK, <container>!<base entry>.
  dexes[]               DEX files read, in read order (archive entry order):
                        dex and dex_sha256 as in refs.
  classes_skipped       class_def entries that could not be read: their code
                        is not scanned and they are absent from the hierarchy.
  methods_undecoded     Methods whose bytecode the decoder rejected: none of
                        their instructions is scanned.
  errors                DEX files that could not be opened, and classes whose
                        interface list could not be read, with the reason.
  targets[]             One per requested target: method targets in
                        command-line order, then string targets.
  kind                  method or string.
  target                The requested text, as given.
  refs_total            Sites that match the target, before --dex-xrefs-max.
  truncated             True if refs holds fewer than refs_total.
  refs[]                In read order: DEX, class_def order, direct then
                        virtual methods, offset.
  dex                   DEX holding the site: archive entry name, verbatim
                        (`classes2.dex`, `/` not flattened), or path of the
                        raw DEX given as argument; the dex of --callgraph and
                        --disasm. For an XAPK, the entry name inside the base.
  dex_sha256            Full SHA-256 (64 lowercase hex) of the bytes of that
                        DEX.
  class                 Descriptor of the class whose method holds the site.
  method                Name of that method followed by its exact descriptor,
                        no separator (`a(JLandroid/content/Context;)V`), as the
                        method header of --disasm. With class, dex and
                        dex_sha256: a method anchor as is.
  offset                Offset of the instruction in bytes from the start of
                        insns, integer: callsite_offset of --callgraph, and the
                        first column of --disasm, which prints it in hex.
  opcode                Mnemonic as dex-bytecode writes it: invoke-virtual,
                        invoke-super, invoke-direct, invoke-static,
                        invoke-interface, their /range forms, invoke-polymorphic
                        and its /range form (the method_id is the
                        signature-polymorphic method), const-string,
                        const-string/jumbo.
  match                 exact, via_superclass, via_subclass, via_interface or
                        string.
  exact                 match: the method_id names the target class, name and
                        descriptor.
  via_superclass        match: the method_id names a superclass of the target
                        class, at any depth: a call on the superclass type that
                        may dispatch to the target's override.
  via_subclass          match: the method_id names a class whose superclass
                        chain holds the target class, or which implements it
                        (directly, through a superclass, or through an extended
                        interface) when the target class is an interface: a
                        call that may resolve to the target by inheritance.
  via_interface         match: the method_id names an interface that the target
                        class implements, declared by it or by one of its
                        superclasses, or extended by one of those interfaces.
  string                match: a const-string site of a string target.
  referenced            Method targets only: the method_id as written,
                        <class>-><name><exact descriptor>; it differs from the
                        target for via_* matches.
  value                 String targets only: the whole string, never cut.

LIMITS
  A via_* reference is a candidate, not a proven target: dispatch depends on the
  runtime type of the receiver. A class absent from the DEX read (framework,
  library not shipped, code loaded at runtime) breaks the chain: no relation
  goes through it. Reflection (Method.invoke, Class.forName), desugared lambdas
  invoked by invoke-custom (a callsite@, no method@), method handles and calls
  from native code (CallVoidMethod…) escape the mode. An obfuscated name shared
  by classes without a hierarchy link is not related: only superclasses and
  interfaces relate two classes. A method_id or string_id outside its table is
  skipped. A string built at runtime, or a static final String initialised by a
  compile-time constant (encoded_static_values, see --disasm), has no
  const-string site.

TEXT OUTPUT
  The `; dex <name> <sha256>` header of --disasm, then one block per target,
  `== <kind> <target>  refs <refs_total> ==` followed by (truncated) when cut,
  then one line per ref: dex, class->method, offset in hex, opcode, match, and
  referenced or the quoted value. Then the unreadable class and undecoded
  method counts when not zero, and one line per error.\
"
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "Lapp/Base;";
    const CHILD: &str = "Lapp/Child;";
    const LEAF: &str = "Lapp/Leaf;";
    const API: &str = "Lapp/Api;";
    const ROOT_API: &str = "Lapp/RootApi;";
    const OTHER: &str = "Lother/Same;";
    const SEND: &str = "(Ljava/lang/String;)V";

    /// Leaf extends Child extends Base extends Object; Base implements Api,
    /// which extends RootApi. Other is unrelated.
    fn hierarchy() -> Hierarchy {
        let mut h = Hierarchy::default();
        let object = "Ljava/lang/Object;";
        for (class, sup) in [
            (LEAF, CHILD),
            (CHILD, BASE),
            (BASE, object),
            (OTHER, object),
            (API, object),
        ] {
            h.supers.insert(class.to_string(), sup.to_string());
        }
        let api = vec![API.to_string()];
        let root = vec![ROOT_API.to_string()];
        h.interfaces.insert(BASE.to_string(), api);
        h.interfaces.insert(API.to_string(), root);
        h
    }

    fn invoke(offset: u64, opcode: &str, class: &str, name: &str, descriptor: &str) -> Site {
        let called = Called {
            class: class.to_string(),
            name: name.to_string(),
            descriptor: descriptor.to_string(),
        };
        Site {
            dex: 0,
            class: "Lapp/Caller;".to_string(),
            method: "run()V".to_string(),
            offset,
            opcode: opcode.to_string(),
            reference: Reference::Method(called),
        }
    }

    fn string(dex: usize, offset: u64, value: &str) -> Site {
        Site {
            dex,
            class: "Lapp/Net;".to_string(),
            method: "<clinit>()V".to_string(),
            offset,
            opcode: "const-string".to_string(),
            reference: Reference::Str(value.to_string()),
        }
    }

    fn scan() -> Scan {
        Scan {
            sites: vec![
                invoke(0x10, "invoke-virtual", CHILD, "send", SEND),
                invoke(0x20, "invoke-virtual", BASE, "send", SEND),
                invoke(0x30, "invoke-virtual", LEAF, "send", SEND),
                invoke(0x40, "invoke-interface", API, "send", SEND),
                invoke(0x50, "invoke-interface", ROOT_API, "send", SEND),
                invoke(0x60, "invoke-virtual", OTHER, "send", SEND),
                invoke(0x70, "invoke-virtual", BASE, "send", "(I)V"),
                invoke(0x80, "invoke-direct", BASE, "send", SEND),
                invoke(0x90, "invoke-virtual/range", CHILD, "send", "(I)V"),
                string(0, 0x4, "https://C2.example/api"),
                string(1, 0x8, "c2.example"),
                string(1, 0xc, "unrelated"),
            ],
            hierarchy: hierarchy(),
            ..Scan::default()
        }
    }

    fn dexes() -> Vec<DexOrigin> {
        let origin = |dex: &str, fill: &str| DexOrigin {
            dex: dex.to_string(),
            dex_sha256: fill.repeat(64),
        };
        vec![origin("classes.dex", "a"), origin("classes2.dex", "b")]
    }

    fn method(text: &str) -> MethodTarget {
        parse_method_target(text).unwrap()
    }

    fn found(options: &DexXrefsOptions) -> Vec<TargetRefs> {
        collect(&scan(), &dexes(), options)
    }

    fn matches(t: &TargetRefs) -> Vec<(u64, &str)> {
        t.refs.iter().map(|r| (r.offset, r.matched)).collect()
    }

    fn child_send(hierarchy: bool) -> DexXrefsOptions {
        DexXrefsOptions {
            methods: vec![method("Lapp/Child;->send(Ljava/lang/String;)V")],
            hierarchy,
            ..DexXrefsOptions::default()
        }
    }

    #[test]
    fn without_the_hierarchy_only_the_exact_class_matches() {
        let targets = found(&child_send(false));
        assert_eq!(matches(&targets[0]), [(0x10, MATCH_EXACT)]);
        let r = &targets[0].refs[0];
        let anchor = (r.dex.as_str(), r.class.as_str(), r.method.as_str());
        assert_eq!(anchor, ("classes.dex", "Lapp/Caller;", "run()V"));
        assert_eq!(r.dex_sha256, "a".repeat(64));
        assert_eq!(r.opcode, "invoke-virtual");
        let referenced = "Lapp/Child;->send(Ljava/lang/String;)V";
        assert_eq!(r.referenced.as_deref(), Some(referenced));
        assert!(r.value.is_none());
    }

    #[test]
    fn the_hierarchy_adds_superclasses_subclasses_and_interfaces() {
        let targets = found(&child_send(true));
        let expected = [
            (0x10, MATCH_EXACT),
            (0x20, MATCH_SUPERCLASS),
            (0x30, MATCH_SUBCLASS),
            (0x40, MATCH_INTERFACE),
            (0x50, MATCH_INTERFACE),
        ];
        assert_eq!(matches(&targets[0]), expected);
        assert_eq!((targets[0].refs_total, targets[0].truncated), (5, false));
    }

    #[test]
    fn a_shared_name_without_a_hierarchy_link_is_not_related() {
        let h = hierarchy();
        assert_eq!(h.relation(CHILD, OTHER), None);
        assert_eq!(h.relation(OTHER, CHILD), None);
    }

    #[test]
    fn an_interface_target_reaches_its_implementations_as_subclasses() {
        let h = hierarchy();
        assert_eq!(h.relation(API, BASE), Some(MATCH_SUBCLASS));
        assert_eq!(h.relation(ROOT_API, LEAF), Some(MATCH_SUBCLASS));
        assert_eq!(h.relation(API, ROOT_API), Some(MATCH_INTERFACE));
        assert_eq!(h.relation(LEAF, BASE), Some(MATCH_SUPERCLASS));
    }

    #[test]
    fn invoke_direct_never_matches_through_the_hierarchy() {
        let targets = found(&child_send(true));
        let offsets: Vec<u64> = targets[0].refs.iter().map(|r| r.offset).collect();
        assert!(!offsets.contains(&0x80));
    }

    #[test]
    fn a_target_without_descriptor_matches_every_descriptor() {
        let options = DexXrefsOptions {
            methods: vec![method("Lapp/Child;->send")],
            ..DexXrefsOptions::default()
        };
        let targets = found(&options);
        let expected = [(0x10, MATCH_EXACT), (0x90, MATCH_EXACT)];
        assert_eq!(matches(&targets[0]), expected);
        assert_eq!(targets[0].refs[1].opcode, "invoke-virtual/range");
        assert_eq!(targets[0].target, "Lapp/Child;->send");
        assert_eq!(targets[0].kind, KIND_METHOD);
    }

    #[test]
    fn strings_match_case_insensitively_and_keep_the_whole_value() {
        let options = DexXrefsOptions {
            strings: vec!["C2.EXAMPLE".to_string()],
            ..DexXrefsOptions::default()
        };
        let targets = found(&options);
        let t = &targets[0];
        assert_eq!((t.kind, t.refs_total), (KIND_STRING, 2));
        assert_eq!(t.target, "C2.EXAMPLE");
        let values: Vec<&str> = t.refs.iter().filter_map(|r| r.value.as_deref()).collect();
        assert_eq!(values, ["https://C2.example/api", "c2.example"]);
        let plain = |r: &XrefSite| r.matched == MATCH_STRING && r.referenced.is_none();
        assert!(t.refs.iter().all(plain));
        assert_eq!(t.refs[1].dex, "classes2.dex");
        assert_eq!(t.refs[1].dex_sha256, "b".repeat(64));
    }

    #[test]
    fn the_cap_keeps_an_exact_total_per_target() {
        let options = DexXrefsOptions {
            strings: vec!["example".to_string()],
            max: 1,
            ..child_send(true)
        };
        let targets = found(&options);
        assert_eq!(targets.len(), 2);
        assert_eq!((targets[0].refs.len(), targets[0].refs_total), (1, 5));
        assert!(targets[0].truncated);
        assert_eq!((targets[1].refs.len(), targets[1].refs_total), (1, 2));
    }

    #[test]
    fn json_names_the_match_field_and_leaves_out_absent_values() {
        let options = DexXrefsOptions {
            methods: vec![method("Lapp/Base;->send(Ljava/lang/String;)V")],
            ..DexXrefsOptions::default()
        };
        let targets = found(&options);
        let json = serde_json::to_value(&targets[0]).unwrap();
        let first = &json["refs"][0];
        assert_eq!(first["match"], MATCH_EXACT);
        assert_eq!(first["offset"], 0x20);
        assert!(first.get("value").is_none());
        assert!(first.get("matched").is_none());
        assert_eq!(json["refs_total"], 2);
        assert_eq!(json["refs"][1]["opcode"], "invoke-direct");
    }

    #[test]
    fn method_targets_are_parsed_or_refused_like_callgraph() {
        let t = method("Lcom/x/Y;->run(Ljava/lang/String;)V");
        assert_eq!((t.class.as_str(), t.name.as_str()), ("Lcom/x/Y;", "run"));
        assert_eq!(t.descriptor.as_deref(), Some("(Ljava/lang/String;)V"));
        assert_eq!(method("Lcom/x/Y;-><init>").descriptor, None);
        for bad in [
            "com.x.Y.run",
            "Lcom/x/Y->run",
            "Lcom/x/Y;->",
            "Lcom/x/Y;->run(I",
            "Lcom/x/Y;->run(I)",
        ] {
            let why = parse_method_target(bad).unwrap_err();
            assert!(why.contains(&format!("{bad:?}")), "{why}");
        }
        let items = ["a".to_string(), "b".to_string(), "a".to_string()];
        assert_eq!(parse_string_targets(&items).unwrap(), ["a", "b"]);
        assert!(parse_string_targets(&[String::new()]).is_err());
    }

    #[test]
    fn a_superclass_cycle_does_not_loop() {
        let mut h = Hierarchy::default();
        h.supers.insert("La;".to_string(), "Lb;".to_string());
        h.supers.insert("Lb;".to_string(), "La;".to_string());
        assert_eq!(h.superclasses("La;"), ["Lb;"]);
        assert_eq!(h.relation("La;", "Lc;"), None);
    }

    #[test]
    fn legend_defines_every_dex_xrefs_label() {
        let legend = legend();
        let labels = [
            "--dex-xrefs-method",
            "--dex-xrefs-string",
            "--dex-xrefs-hierarchy",
            "--dex-xrefs-max",
            "input",
            "dexes[]",
            "classes_skipped",
            "methods_undecoded",
            "errors",
            "targets[]",
            "kind",
            "target",
            "refs_total",
            "truncated",
            "refs[]",
            "dex_sha256",
            "class",
            "method",
            "offset",
            "opcode",
            "match",
            "referenced",
            "value",
            MATCH_EXACT,
            MATCH_SUPERCLASS,
            MATCH_SUBCLASS,
            MATCH_INTERFACE,
            MATCH_STRING,
            "LIMITS",
        ];
        for label in labels {
            assert!(legend.contains(label), "{label}");
        }
    }
}
