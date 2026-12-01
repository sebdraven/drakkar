//! Analyse statique de tous les ELF d'un APK et liaison JNI avec les méthodes
//! `native` du DEX (mode `--native`).
//!
//! Lecture seule, sans exécution. Sont lus les en-têtes, les sections, les
//! segments, la table dynamique, les symboles dynamiques, les relocations
//! relatives et les chaînes des sections de données. Le désassemblage n'a lieu
//! qu'avec `--native-disasm` (module `disasm`).
//!
//! Est retenue toute entrée dont les quatre premiers octets DÉCOMPRESSÉS valent
//! `\x7FELF`, quel que soit le chemin : un packer range son stub dans `assets/`,
//! un dropper son exécutable dans `res/raw/` sous un nom quelconque. Le `sha256`
//! suit la sémantique de [`super::native_extract`] : contenu décompressé, jamais
//! tronqué.
//!
//! Dans un `.so` PIE, les trois pointeurs d'une entrée `JNINativeMethod` valent
//! 0 dans le fichier : le chargeur les remplit par relocations relatives. Les
//! emplacements relogés sont donc résolus d'abord, base de chargement 0, et les
//! pointeurs lus à travers cette résolution. Comme le chargeur de bionic, on
//! prend les relocations dans `PT_DYNAMIC` ; les section headers ne servent
//! qu'en son absence.
//!
//! Toutes les étiquettes produites sont définies dans [`legend`].

use anyhow::{Context, Result};
use object::elf;
use object::read::elf::{Dyn, FileHeader, ProgramHeader, SectionHeader, SectionTable, Sym};
use object::Endianness;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::Ipv4Addr;
use std::panic::AssertUnwindSafe;
use std::path::Path;

use super::apkzip::TolerantZip;
use super::dex_facade::DexBin;
use super::native_arch::{expected_arch, parse_elf_header, Abi, Bits, ElfArch, Endian, Machine};
use super::source::Source;

mod async_graph;
mod decode;
mod disasm;
mod fields;
mod find;
mod jni_table;
mod labels;
pub mod native_strings;
mod slice;
mod symex;
mod vcalls;
mod vtables;
mod words;
mod xrefs;

pub use self::async_graph::{
    check_async_queries, parse_async_kinds, parse_async_paths, AsyncEdge, AsyncGraphOptions,
    AsyncGraphReport, AsyncNode, AsyncQuery, AsyncStore, DEFAULT_ASYNC_DEPTH, DEFAULT_ASYNC_MAX,
    DEFAULT_ASYNC_PATH_DEPTH, MAX_ASYNC_DEPTH, MAX_ASYNC_PAIRS,
};
pub use self::disasm::{
    parse_listing_spec, parse_root_spec, DisasmCall, DisasmFunction, DisasmInsn, DisasmOptions,
    ElfDisasm, IndexedString, InvalidPath, JavaMember, JniCall, Listing, ListingInsn, ListingSpec,
    RootSpec, StringIndexRef, StringRef, Syscall, TruncatedAt,
};
pub use self::fields::{
    parse_fields_names, Field, FieldsBound, FieldsCaller, FieldsFunction, FieldsOptions,
    FieldsReport, DEFAULT_FIELDS_FRAGMENT_FANOUT, DEFAULT_FIELDS_MAX, DEFAULT_FIELDS_MIN,
};
pub use self::find::{
    parse_find_access, parse_find_base, parse_find_offsets, parse_find_sizes, FindBase, FindCount,
    FindFunction, FindMatch, FindOptions, FindReport, DEFAULT_FIND_MAX, MAX_FIND_OFFSETS,
};
pub use self::labels::{
    parse_labels_patterns, LabeledFunction, LabeledString, LabelsOptions, LabelsReport,
    DEFAULT_LABELS_FRAGMENT_FANOUT, DEFAULT_LABELS_MAX, DEFAULT_LABELS_STRINGS_MAX,
};
pub use self::slice::{
    parse_slice_at, parse_slice_state, SliceLocation, SliceOptions, SliceQuery, SliceQueryReport,
    SliceReport, SliceSource, SliceStep, DEFAULT_SLICE_DEPTH, DEFAULT_SLICE_MAX_SOURCES,
    DEFAULT_SLICE_MAX_STEPS, MAX_SLICE_DEPTH, MAX_SLICE_LEN, MAX_SLICE_QUERIES, MAX_SLICE_STATE,
};
pub use self::symex::{
    parse_symex_address, parse_symex_peek, parse_symex_spec, Shown, SymexBranch, SymexBudgets,
    SymexCall, SymexOptions, SymexPeek, SymexPeeked, SymexReport, SymexResult, SymexRound,
    SymexWatch, DEFAULT_SYMEX_CALLEE_FORKS, DEFAULT_SYMEX_DEPTH, DEFAULT_SYMEX_FRAGMENT_MAX,
    DEFAULT_SYMEX_MAX_INSNS, DEFAULT_SYMEX_MAX_PATHS, DEFAULT_SYMEX_REFINE, MAX_SYMEX_DEPTH,
    MAX_SYMEX_PEEK,
};
pub use self::vcalls::{
    VcallsCount, VcallsFunction, VcallsMatch, VcallsOptions, VcallsReport, VcallsSource,
    DEFAULT_VCALLS_FRAGMENT_FANOUT, DEFAULT_VCALLS_MAX,
};
pub use self::vtables::{
    parse_vtables_addresses, parse_vtables_elf, parse_vtables_number, parse_vtables_slot, Vtable,
    VtableMethod, VtablesOptions, VtablesReport, DEFAULT_VTABLES_MAX, MAX_VTABLES_ADDRESSES,
};
pub use self::words::{
    parse_words_spec, Word, WordsReport, WordsSpec, MAX_WORDS_COUNT, MAX_WORDS_RANGES,
    MAX_WORDS_TEXT,
};
pub use self::xrefs::{
    parse_xrefs_spec, AddrRef, CodeRef, DataRef, XrefFunction, XrefList, XrefReport, XrefsSpec,
    DEFAULT_XREFS_MAX, MAX_XREFS_TARGETS,
};

/// Catégories d'imports : noms exacts, ou préfixes quand ils finissent par `*`.
pub const IMPORT_CATEGORIES: &[(&str, &str)] = &[
    ("process", "fork execve execl* system popen posix_spawn"),
    ("injection", "ptrace process_vm_writev process_vm_readv"),
    ("dynload", "dlopen dlsym android_dlopen_ext"),
    ("memory", "mmap mprotect munmap mremap"),
    (
        "network",
        "socket connect bind listen accept send* recv* getaddrinfo",
    ),
    ("crypto", "EVP_* AES_* RC4* MD5* SHA*"),
    (
        "anti_analysis",
        "__system_property_get inotify_* prctl kill getppid",
    ),
    ("file", "open openat fopen unlink rename chmod"),
];

/// Exports rangés dans `imports.jni`.
pub const JNI_EXPORTS: &str = "JNI_OnLoad JNI_OnUnload";

pub const SHELL_COMMANDS: &str = "sh su chmod chown mount umount pm am setprop getprop \
    iptables ip6tables busybox toybox insmod kill rm settings dumpsys logcat cat echo dd";

/// Caractères après lesquels une commande de [`SHELL_COMMANDS`] est reconnue.
pub const SHELL_BOUNDARIES: &str = "/;|&`(\"'";

pub const JAVA_PACKAGE_ROOTS: &str = "com/ org/ android/ androidx/ java/ javax/ dalvik/ kotlin/";

pub const STATUS_STATIC: &str = "static";
pub const STATUS_REGISTERED: &str = "registered";
pub const STATUS_AMBIGUOUS: &str = "registered_ambiguous";
pub const STATUS_UNBOUND: &str = "declared_unbound";
pub const STATUS_UNCLAIMED: &str = "native_unclaimed";

/// Upcalls de director SWIG : méthodes Java statiques non natives que le code
/// généré appelle depuis le natif.
pub const SWIG_DIRECTOR_PREFIX: &str = "SwigDirector_";

const ORIGIN_LIB: &str = "lib";
const ORIGIN_RAW: &str = "raw";
const ELF_MAGIC: &[u8] = b"\x7FELF";
const STRINGS_CAP: usize = 50;
const MIN_STRING_CHARS: usize = 4;
const PACKING_ENTROPY: f64 = 7.2;
const MAX_NAME_LEN: usize = 256;
const MAX_SIGNATURE_LEN: usize = 1024;
const MAX_DYNSTR_LEN: usize = 4096;

// Absentes du crate `object`. DT_RELR* : glibc elf/elf.h. *_ANDROID_* : bionic
// libc/include/elf.h.
const DT_RELRSZ: u32 = 35;
const DT_RELR: u32 = 36;
const DT_ANDROID_REL: u32 = 0x6000_000f;
const DT_ANDROID_RELA: u32 = 0x6000_0011;
const DT_ANDROID_RELR: u32 = 0x6fff_e000;
const DT_ANDROID_RELRSZ: u32 = 0x6fff_e001;
const SHT_ANDROID_REL: u32 = 0x6000_0001;
const SHT_ANDROID_RELA: u32 = 0x6000_0002;
const SHT_ANDROID_RELR: u32 = 0x6fff_ff00;

const RELOC_TAGS: [(u32, u32, RelocFormat); 4] = [
    (elf::DT_RELA, elf::DT_RELASZ, RelocFormat::Rela),
    (elf::DT_REL, elf::DT_RELSZ, RelocFormat::Rel),
    (DT_RELR, DT_RELRSZ, RelocFormat::Relr),
    (DT_ANDROID_RELR, DT_ANDROID_RELRSZ, RelocFormat::Relr),
];

const PACKED_TAGS: [(u32, &str); 2] = [
    (DT_ANDROID_REL, "DT_ANDROID_REL (format packé APS2)"),
    (DT_ANDROID_RELA, "DT_ANDROID_RELA (format packé APS2)"),
];

/// Rapport `--native` d'un APK ou d'un ELF brut.
#[derive(Debug, Clone, Serialize)]
pub struct NativeReport {
    pub sha256: String,
    pub dex_available: bool,
    pub dex_sources: Vec<String>,
    pub elfs: Vec<ElfReport>,
    pub binding: Vec<Binding>,
    pub summary: Summary,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub listings: Vec<Listing>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub symex: Vec<SymexReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub xrefs: Vec<XrefReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub words: Vec<WordsReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub vtables: Vec<VtablesReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<LabelsReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub find: Vec<FindReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub slices: Vec<SliceReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub async_graph: Vec<AsyncGraphReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<FieldsReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub vcalls: Vec<VcallsReport>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ElfReport {
    pub path: String,
    /// Split XAPK porteur (`xapk::Split::id`) ; absent pour le base ou un APK.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub split: Option<String>,
    pub origin: &'static str,
    pub sha256: String,
    pub size: u64,
    pub machine: String,
    pub bits: u8,
    pub endian: &'static str,
    pub declared_abi: Option<String>,
    pub abi_mismatch: bool,
    pub elf_type: &'static str,
    pub pie: bool,
    pub stripped: bool,
    pub interp: Option<String>,
    pub sections: Vec<SectionInfo>,
    pub segments: Vec<SegmentInfo>,
    pub needed: Vec<String>,
    pub soname: Option<String>,
    pub init: Option<String>,
    pub init_array_count: u64,
    pub imports: Imports,
    pub exports_count: usize,
    pub jni: JniInfo,
    pub strings: Strings,
    pub anomalies: Vec<String>,
    /// Présent avec `--native-disasm` seulement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disasm: Option<ElfDisasm>,
    /// Présents avec `--native-string-index` seulement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub string_index: Option<Vec<IndexedString>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub string_index_mode: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionInfo {
    pub name: String,
    pub size: u64,
    pub flags: String,
    pub entropy: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SegmentInfo {
    #[serde(rename = "type")]
    pub kind: String,
    pub flags: String,
    pub vaddr: String,
    pub size: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Imports {
    pub process: Vec<String>,
    pub injection: Vec<String>,
    pub dynload: Vec<String>,
    pub memory: Vec<String>,
    pub network: Vec<String>,
    pub crypto: Vec<String>,
    pub anti_analysis: Vec<String>,
    pub file: Vec<String>,
    pub jni: Vec<String>,
    pub other_count: usize,
}

impl Imports {
    /// Les catégories, dans l'ordre de la sortie JSON.
    pub fn categories(&self) -> [(&'static str, &[String]); 9] {
        [
            ("process", self.process.as_slice()),
            ("injection", self.injection.as_slice()),
            ("dynload", self.dynload.as_slice()),
            ("memory", self.memory.as_slice()),
            ("network", self.network.as_slice()),
            ("crypto", self.crypto.as_slice()),
            ("anti_analysis", self.anti_analysis.as_slice()),
            ("file", self.file.as_slice()),
            ("jni", self.jni.as_slice()),
        ]
    }

    fn add(&mut self, symbol: &str) {
        let bucket = match import_category(symbol) {
            Some("process") => &mut self.process,
            Some("injection") => &mut self.injection,
            Some("dynload") => &mut self.dynload,
            Some("memory") => &mut self.memory,
            Some("network") => &mut self.network,
            Some("crypto") => &mut self.crypto,
            Some("anti_analysis") => &mut self.anti_analysis,
            Some("file") => &mut self.file,
            _ => {
                self.other_count += 1;
                return;
            }
        };
        bucket.push(symbol.to_string());
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct JniInfo {
    pub jni_onload: bool,
    pub registernatives_string: bool,
    pub jni_registration: &'static str,
    pub static_exports: Vec<StaticExport>,
    pub registered: Vec<RegisteredMethod>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub swig_director_upcalls: Vec<SwigUpcall>,
}

impl Default for JniInfo {
    fn default() -> Self {
        JniInfo {
            jni_onload: false,
            registernatives_string: false,
            jni_registration: "none",
            static_exports: Vec::new(),
            registered: Vec::new(),
            swig_director_upcalls: Vec::new(),
        }
    }
}

/// Entrée `{method, signature}` de la table que le `swig_module_init` généré
/// par SWIG passe à GetStaticMethodID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SwigUpcall {
    pub name: String,
    pub signature: String,
    pub table_offset: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StaticExport {
    pub symbol: String,
    pub class: String,
    pub method: String,
    pub signature: Option<String>,
    /// Bit Thumb déjà effacé. Exposé dans `binding[].fn_offset`.
    #[serde(skip)]
    pub address: u64,
}

impl StaticExport {
    fn binds(&self, m: &NativeMethod) -> bool {
        self.class == m.class
            && self.method == m.name
            && self.signature.as_deref().is_none_or(|s| s == m.params)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegisteredMethod {
    pub name: String,
    pub signature: String,
    pub fn_offset: String,
    pub table_offset: String,
    pub thumb: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct StringBucket {
    pub total: usize,
    pub items: Vec<String>,
}

impl StringBucket {
    fn push(&mut self, s: &str) {
        self.total += 1;
        if self.items.len() < STRINGS_CAP {
            self.items.push(s.to_string());
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Strings {
    pub paths: StringBucket,
    pub urls: StringBucket,
    pub ips: StringBucket,
    pub shell: StringBucket,
    pub java_classes: StringBucket,
    pub jni_signatures: StringBucket,
}

impl Strings {
    pub fn categories(&self) -> [(&'static str, &StringBucket); 6] {
        [
            ("paths", &self.paths),
            ("urls", &self.urls),
            ("ips", &self.ips),
            ("shell", &self.shell),
            ("java_classes", &self.java_classes),
            ("jni_signatures", &self.jni_signatures),
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Binding {
    pub java: String,
    pub status: &'static str,
    pub elf: Option<String>,
    pub elf_sha256: Option<String>,
    pub fn_offset: Option<String>,
    pub candidates: Vec<String>,
    /// Avec `--native-disasm`, sur une ligne registered_ambiguous levée par un
    /// RegisterNatives dont la classe vient de FindClass.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disambiguated_by: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
}

impl Binding {
    fn found(
        java: &str,
        status: &'static str,
        elf: &ElfReport,
        fn_offset: String,
        candidates: Vec<String>,
    ) -> Self {
        Binding {
            java: java.to_string(),
            status,
            elf: Some(elf.path.clone()),
            elf_sha256: Some(elf.sha256.clone()),
            fn_offset: Some(fn_offset),
            candidates,
            disambiguated_by: None,
            class: None,
        }
    }

    fn unbound(java: String) -> Self {
        Binding {
            java,
            status: STATUS_UNBOUND,
            elf: None,
            elf_sha256: None,
            fn_offset: None,
            candidates: Vec::new(),
            disambiguated_by: None,
            class: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub elf_count: usize,
    pub native_methods_declared: usize,
    pub bound_static: usize,
    pub bound_registered: usize,
    pub ambiguous: usize,
    pub unbound: usize,
    pub unclaimed: usize,
}

/// Méthode `ACC_NATIVE` du DEX.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeMethod {
    /// Forme Dalvik : `Lcom/foo/Bar;`.
    pub class: String,
    pub name: String,
    /// Arguments seuls : `(ILjava/lang/String;)`.
    pub params: String,
    pub ret: String,
}

impl NativeMethod {
    pub fn java(&self) -> String {
        let NativeMethod {
            class,
            name,
            params,
            ret,
        } = self;
        format!("{class}->{name}{params}{ret}")
    }

    pub fn signature(&self) -> String {
        format!("{}{}", self.params, self.ret)
    }
}

/// Analyse un APK, puis les splits ABI d'un XAPK dont il est le base (`splits`,
/// vide pour un APK simple). Seule une archive illisible fait échouer le mode :
/// un ELF illisible devient une anomalie, une entrée illisible ou un split
/// illisible une erreur. `extra_dex` : APK ou DEX bruts dont les méthodes
/// natives s'ajoutent à celles de l'APK. `disasm` active `--native-disasm`.
pub fn analyze_apk(
    src: impl Into<Source>,
    splits: &[super::xapk::Split],
    extra_dex: &[Source],
    disasm: Option<&DisasmOptions>,
) -> Result<NativeReport> {
    let src = src.into();
    let sha256 = src.sha256()?;
    let mut errors = Vec::new();
    let mut elfs = Vec::new();
    let mut kept = Vec::new();
    let native = splits.iter().filter(|s| s.native);
    let archives =
        std::iter::once((&src, None)).chain(native.map(|s| (&s.source, Some(s.id.as_str()))));
    for (archive, split) in archives {
        let zip = match (archive.tolerant(), split) {
            (Ok(zip), _) => zip,
            (Err(e), None) => return Err(e),
            (Err(e), Some(id)) => {
                errors.push(format!("split {id} : illisible ({e:#})"));
                continue;
            }
        };
        let at = |name: &str| match split {
            Some(split) => format!("{split}!{name}"),
            None => name.to_string(),
        };
        for (index, entry) in zip.entries().iter().enumerate() {
            let bytes = match zip.read(index) {
                Ok(bytes) => bytes,
                Err(e) => {
                    errors.push(format!("{}: entrée illisible ({e:#})", at(&entry.name)));
                    continue;
                }
            };
            if bytes.starts_with(ELF_MAGIC) {
                let mut elf = analyze_elf(&entry.name, &bytes);
                elf.split = split.map(str::to_string);
                elfs.push(elf);
                if disasm.is_some() {
                    kept.push(bytes);
                }
            }
        }
    }
    let mut sources = vec![src];
    sources.extend_from_slice(extra_dex);
    Ok(finish(sha256, elfs, &kept, &sources, disasm, errors))
}

/// ELF brut, reconnu à son magic. `dex` : APK ou DEX bruts dont les méthodes
/// natives sont liées à cet ELF ; vide, binding est vide.
pub fn analyze_elf_file(
    path: &Path,
    dex: &[Source],
    disasm: Option<&DisasmOptions>,
) -> Result<NativeReport> {
    let bytes = std::fs::read(path).with_context(|| format!("lecture {}", path.display()))?;
    if !bytes.starts_with(ELF_MAGIC) {
        anyhow::bail!("{} : magic ELF 7F 45 4C 46 absent", path.display());
    }
    let name = match path.file_name() {
        Some(name) => name.to_string_lossy().into_owned(),
        None => path.display().to_string(),
    };
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    let elf = analyze_elf_as(&name, ORIGIN_RAW, &bytes);
    let kept = if disasm.is_some() {
        vec![bytes]
    } else {
        Vec::new()
    };
    Ok(finish(sha256, vec![elf], &kept, dex, disasm, Vec::new()))
}

/// Les quatre premiers octets du fichier valent 7F 45 4C 46.
pub fn is_elf_file(path: &Path) -> bool {
    let mut magic = [0u8; 4];
    let read = std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut magic));
    read.is_ok() && magic[..] == *ELF_MAGIC
}

/// Fin commune des modes APK et ELF brut : désassemblage, tables lues par le
/// code, liaison. `kept` : octets des ELF, dans l'ordre de `elfs`, avec
/// `disasm` seulement. `dex` : sources de méthodes natives, dans l'ordre.
fn finish(
    sha256: String,
    mut elfs: Vec<ElfReport>,
    kept: &[Vec<u8>],
    dex: &[Source],
    disasm: Option<&DisasmOptions>,
    mut errors: Vec<String>,
) -> NativeReport {
    let lists: Vec<Vec<NativeMethod>> = dex
        .iter()
        .filter_map(|source| declared_natives(source, &mut errors))
        .collect();
    let natives = (!lists.is_empty()).then(|| merge_natives(lists));
    if let Some(options) = disasm {
        self::disasm::silence_panics(|| {
            for (elf, bytes) in elfs.iter_mut().zip(kept) {
                self::disasm::run(bytes, elf, options);
            }
        });
        self::disasm::warn_unmatched_roots(&elfs, options);
        for elf in &mut elfs {
            self::disasm::adopt_tables(elf);
        }
    }
    let mut binding = match &natives {
        Some(natives) => bind(natives, &elfs),
        None => Vec::new(),
    };
    if disasm.is_some() {
        self::disasm::disambiguate(&elfs, &mut binding);
    }
    let declared = natives.as_ref().map_or(0, Vec::len);
    let summary = summarize(&binding, declared, elfs.len());
    NativeReport {
        sha256,
        dex_available: natives.is_some(),
        dex_sources: dex.iter().map(|s| s.to_string()).collect(),
        elfs,
        binding,
        summary,
        listings: Vec::new(),
        symex: Vec::new(),
        xrefs: Vec::new(),
        words: Vec::new(),
        vtables: Vec::new(),
        labels: Vec::new(),
        find: Vec::new(),
        slices: Vec::new(),
        async_graph: Vec::new(),
        fields: Vec::new(),
        vcalls: Vec::new(),
        errors,
    }
}

/// `--native-listing` sur un rapport déjà désassemblé. `input` : l'APK ou l'ELF
/// brut analysé, d'où les octets de chaque ELF retenu sont relus ; `splits` :
/// ceux passés à [`analyze_apk`], d'où sont relus les ELF de split.
pub fn add_listings(
    report: &mut NativeReport,
    input: impl Into<Source>,
    splits: &[super::xapk::Split],
    specs: &[ListingSpec],
    max_insns: usize,
) {
    if specs.is_empty() {
        return;
    }
    let reread = Reread::open(&report.elfs, input.into(), splits);
    self::disasm::silence_panics(|| {
        for spec in specs {
            let mut matched = false;
            for elf in &report.elfs {
                if spec.elf.as_deref().is_some_and(|path| path != elf.path) {
                    continue;
                }
                matched = true;
                let listing = match reread.bytes(elf) {
                    Ok(bytes) => self::disasm::listing(&bytes, elf, spec, max_insns),
                    Err(why) => Err(why),
                };
                match listing {
                    Ok(listing) => report.listings.push(listing),
                    Err(why) => report
                        .errors
                        .push(format!("listing {spec} ({}) : {why}", elf.path)),
                }
            }
            if !matched {
                report
                    .errors
                    .push(format!("listing {spec} : aucun ELF de ce chemin"));
            }
        }
    });
}

/// `--native-symex` : propagation symbolique dans chaque fonction de `specs`,
/// octets relus comme pour [`add_listings`]. `*` ne retient que les ELF AArch64
/// dont un segment exécutable contient le début ; aucun = erreur.
pub fn add_symex(
    report: &mut NativeReport,
    input: impl Into<Source>,
    splits: &[super::xapk::Split],
    specs: &[ListingSpec],
    options: &SymexOptions,
) {
    if specs.is_empty() {
        return;
    }
    let reread = Reread::open(&report.elfs, input.into(), splits);
    self::disasm::silence_panics(|| {
        for spec in specs {
            let named = spec.elf.as_deref();
            let start = hex(spec.start);
            let mut answered = false;
            for elf in &report.elfs {
                let wanted = match named {
                    Some(path) => path == elf.path,
                    None => elf.machine == "aarch64",
                };
                if !wanted {
                    continue;
                }
                let outcome = match reread.bytes(elf) {
                    Ok(bytes) => self::symex::run(&bytes, elf, spec.start, options),
                    Err(why) => Err(why),
                };
                let error = match outcome {
                    Ok(Some(found)) => {
                        report.symex.push(found);
                        None
                    }
                    Ok(None) if named.is_none() => continue,
                    Ok(None) => Some(format!("{start} hors segment LOAD exécutable")),
                    Err(why) => Some(why),
                };
                if let Some(why) = error {
                    let message = format!("symex {spec} ({}) : {why}", elf.path);
                    report.errors.push(message);
                }
                answered = true;
            }
            if !answered {
                let why = match named {
                    Some(_) => "aucun ELF de ce chemin".to_string(),
                    None => format!("aucun ELF AArch64 n'a de code exécutable en {start}"),
                };
                report.errors.push(format!("symex {spec} : {why}"));
            }
        }
    });
}

/// `--native-xrefs` : références vers les adresses de chaque spec, octets relus
/// comme pour [`add_listings`]. `*` ne retient, pour chaque adresse, que les ELF
/// AArch64 qui la contiennent ; aucun = erreur.
pub fn add_xrefs(
    report: &mut NativeReport,
    input: impl Into<Source>,
    splits: &[super::xapk::Split],
    specs: &[XrefsSpec],
    max: usize,
) {
    if specs.is_empty() {
        return;
    }
    let reread = Reread::open(&report.elfs, input.into(), splits);
    self::disasm::silence_panics(|| {
        for spec in specs {
            let named = spec.elf.as_deref();
            let mut matched = false;
            let mut held = HashSet::new();
            for elf in &report.elfs {
                let wanted = match named {
                    Some(path) => path == elf.path,
                    None => elf.machine == "aarch64",
                };
                if !wanted {
                    continue;
                }
                matched = true;
                let every = named.is_some();
                let outcome = match reread.bytes(elf) {
                    Ok(bytes) => self::xrefs::run(&bytes, elf, &spec.targets, every, max),
                    Err(why) => Err(why),
                };
                match outcome {
                    Ok(found) => {
                        held.extend(found.iter().map(|x| x.target.clone()));
                        report.xrefs.extend(found);
                    }
                    Err(why) => {
                        let message = format!("xrefs {spec} ({}) : {why}", elf.path);
                        report.errors.push(message);
                    }
                }
            }
            if named.is_some() {
                if !matched {
                    let why = "aucun ELF de ce chemin";
                    report.errors.push(format!("xrefs {spec} : {why}"));
                }
                continue;
            }
            for target in spec.targets.iter().map(|&at| hex(at)) {
                if !held.contains(&target) {
                    let why = format!("aucun ELF AArch64 n'a de section qui contient {target}");
                    report.errors.push(format!("xrefs {spec} : {why}"));
                }
            }
        }
    });
}

/// `--native-words` : mots lus à chaque plage de `specs`, octets relus comme
/// pour [`add_listings`]. `*` ne retient, pour chaque plage, que les ELF AArch64
/// qui contiennent son début ; aucun = erreur.
pub fn add_words(
    report: &mut NativeReport,
    input: impl Into<Source>,
    splits: &[super::xapk::Split],
    specs: &[WordsSpec],
) {
    if specs.is_empty() {
        return;
    }
    let reread = Reread::open(&report.elfs, input.into(), splits);
    self::disasm::silence_panics(|| {
        for spec in specs {
            let named = spec.elf.as_deref();
            let mut matched = false;
            let mut held = HashSet::new();
            for elf in &report.elfs {
                let wanted = match named {
                    Some(path) => path == elf.path,
                    None => elf.machine == "aarch64",
                };
                if !wanted {
                    continue;
                }
                matched = true;
                let every = named.is_some();
                let outcome = match reread.bytes(elf) {
                    Ok(bytes) => self::words::run(&bytes, elf, &spec.ranges, every),
                    Err(why) => Err(why),
                };
                match outcome {
                    Ok(found) => {
                        held.extend(found.iter().map(|w| w.start.clone()));
                        report.words.extend(found);
                    }
                    Err(why) => {
                        let message = format!("words {spec} ({}) : {why}", elf.path);
                        report.errors.push(message);
                    }
                }
            }
            if named.is_some() {
                if !matched {
                    let why = "aucun ELF de ce chemin";
                    report.errors.push(format!("words {spec} : {why}"));
                }
                continue;
            }
            for start in spec.ranges.iter().map(|&(at, _)| hex(at)) {
                if !held.contains(&start) {
                    let why = format!("aucun ELF AArch64 n'a de section qui contient {start}");
                    report.errors.push(format!("words {spec} : {why}"));
                }
            }
        }
    });
}

/// `--native-vtables` : tables de méthodes de chaque ELF retenu, octets relus
/// comme pour [`add_listings`]. `*` retient les ELF AArch64 ; aucun = erreur.
pub fn add_vtables(
    report: &mut NativeReport,
    input: impl Into<Source>,
    splits: &[super::xapk::Split],
    options: Option<&VtablesOptions>,
) {
    let Some(options) = options else {
        return;
    };
    let reread = Reread::open(&report.elfs, input.into(), splits);
    let named = options.elf.as_deref();
    let label = named.unwrap_or("*");
    self::disasm::silence_panics(|| {
        let mut matched = false;
        for elf in &report.elfs {
            let wanted = match named {
                Some(path) => path == elf.path,
                None => elf.machine == "aarch64",
            };
            if !wanted {
                continue;
            }
            matched = true;
            let outcome = match reread.bytes(elf) {
                Ok(bytes) => self::vtables::run(&bytes, elf, options),
                Err(why) => Err(why),
            };
            match outcome {
                Ok(found) => report.vtables.push(found),
                Err(why) => {
                    let message = format!("vtables {label} ({}) : {why}", elf.path);
                    report.errors.push(message);
                }
            }
        }
        if !matched {
            let why = match named {
                Some(_) => "aucun ELF de ce chemin",
                None => "aucun ELF AArch64",
            };
            report.errors.push(format!("vtables {label} : {why}"));
        }
    });
}

/// `--native-labels` : chaînes et étiquette par fonction de chaque ELF retenu,
/// octets relus comme pour [`add_listings`]. `*` retient les ELF AArch64 ;
/// aucun = erreur.
pub fn add_labels(
    report: &mut NativeReport,
    input: impl Into<Source>,
    splits: &[super::xapk::Split],
    options: Option<&LabelsOptions>,
) {
    let Some(options) = options else {
        return;
    };
    let reread = Reread::open(&report.elfs, input.into(), splits);
    let named = options.elf.as_deref();
    let label = named.unwrap_or("*");
    self::disasm::silence_panics(|| {
        let mut matched = false;
        for elf in &report.elfs {
            let wanted = match named {
                Some(path) => path == elf.path,
                None => elf.machine == "aarch64",
            };
            if !wanted {
                continue;
            }
            matched = true;
            let outcome = match reread.bytes(elf) {
                Ok(bytes) => self::labels::run(&bytes, elf, options),
                Err(why) => Err(why),
            };
            match outcome {
                Ok(found) => report.labels.push(found),
                Err(why) => {
                    let message = format!("labels {label} ({}) : {why}", elf.path);
                    report.errors.push(message);
                }
            }
        }
        if !matched {
            let why = match named {
                Some(_) => "aucun ELF de ce chemin",
                None => "aucun ELF AArch64",
            };
            report.errors.push(format!("labels {label} : {why}"));
        }
    });
}

/// `--native-find` : accès à des décalages de structure dans le code de chaque
/// ELF retenu, octets relus comme pour [`add_listings`]. `*` retient les ELF
/// AArch64 ; aucun = erreur.
pub fn add_find(
    report: &mut NativeReport,
    input: impl Into<Source>,
    splits: &[super::xapk::Split],
    options: Option<&FindOptions>,
) {
    let Some(options) = options else {
        return;
    };
    let reread = Reread::open(&report.elfs, input.into(), splits);
    let named = options.elf.as_deref();
    let label = named.unwrap_or("*");
    self::disasm::silence_panics(|| {
        let mut matched = false;
        for elf in &report.elfs {
            let wanted = match named {
                Some(path) => path == elf.path,
                None => elf.machine == "aarch64",
            };
            if !wanted {
                continue;
            }
            matched = true;
            let outcome = match reread.bytes(elf) {
                Ok(bytes) => self::find::run(&bytes, elf, options),
                Err(why) => Err(why),
            };
            match outcome {
                Ok(found) => report.find.push(found),
                Err(why) => {
                    let message = format!("find {label} ({}) : {why}", elf.path);
                    report.errors.push(message);
                }
            }
        }
        if !matched {
            let why = match named {
                Some(_) => "aucun ELF de ce chemin",
                None => "aucun ELF AArch64",
            };
            report.errors.push(format!("find {label} : {why}"));
        }
    });
}

/// `--native-slice` : remontée depuis les requêtes de `options` dans la
/// fonction de `spec`, octets relus comme pour [`add_listings`]. `*` retient
/// les ELF AArch64 dont un segment LOAD exécutable contient la fonction ;
/// aucun = erreur.
pub fn add_slice(
    report: &mut NativeReport,
    input: impl Into<Source>,
    splits: &[super::xapk::Split],
    spec: Option<&ListingSpec>,
    options: &SliceOptions,
) {
    let Some(spec) = spec else {
        return;
    };
    let reread = Reread::open(&report.elfs, input.into(), splits);
    let named = spec.elf.as_deref();
    let start = hex(spec.start);
    self::disasm::silence_panics(|| {
        let mut answered = false;
        for elf in &report.elfs {
            let wanted = match named {
                Some(path) => path == elf.path,
                None => elf.machine == "aarch64",
            };
            if !wanted {
                continue;
            }
            let outcome = match reread.bytes(elf) {
                Ok(bytes) => self::slice::run(&bytes, elf, spec.start, options),
                Err(why) => Err(why),
            };
            let error = match outcome {
                Ok(Some(found)) => {
                    report.slices.push(found);
                    None
                }
                Ok(None) if named.is_none() => continue,
                Ok(None) => Some(format!("{start} hors segment LOAD exécutable")),
                Err(why) => Some(why),
            };
            if let Some(why) = error {
                report
                    .errors
                    .push(format!("slice {spec} ({}) : {why}", elf.path));
            }
            answered = true;
        }
        if !answered {
            let why = match named {
                Some(_) => "aucun ELF de ce chemin".to_string(),
                None => format!("aucun ELF AArch64 n'a de code exécutable en {start}"),
            };
            report.errors.push(format!("slice {spec} : {why}"));
        }
    });
}

/// `--native-async-graph` : graphe d'appels et de fabrication de tables de
/// chaque ELF retenu, octets relus comme pour [`add_listings`]. `*` retient
/// les ELF AArch64 ; aucun = erreur.
pub fn add_async_graph(
    report: &mut NativeReport,
    input: impl Into<Source>,
    splits: &[super::xapk::Split],
    options: Option<&AsyncGraphOptions>,
) {
    let Some(options) = options else {
        return;
    };
    let reread = Reread::open(&report.elfs, input.into(), splits);
    let named = options.elf.as_deref();
    let label = named.unwrap_or("*");
    self::disasm::silence_panics(|| {
        let mut matched = false;
        for elf in &report.elfs {
            let wanted = match named {
                Some(path) => path == elf.path,
                None => elf.machine == "aarch64",
            };
            if !wanted {
                continue;
            }
            matched = true;
            let outcome = match reread.bytes(elf) {
                Ok(bytes) => self::async_graph::run(&bytes, elf, options),
                Err(why) => Err(why),
            };
            match outcome {
                Ok(found) => report.async_graph.push(found),
                Err(why) => {
                    let message = format!("async_graph {label} ({}) : {why}", elf.path);
                    report.errors.push(message);
                }
            }
        }
        if !matched {
            let why = match named {
                Some(_) => "aucun ELF de ce chemin",
                None => "aucun ELF AArch64",
            };
            report.errors.push(format!("async_graph {label} : {why}"));
        }
    });
}

/// `--native-fields` : noms de champs référencés par les désérialiseurs de
/// chaque ELF retenu, octets relus comme pour [`add_listings`]. `*` retient
/// les ELF AArch64 ; aucun = erreur.
pub fn add_fields(
    report: &mut NativeReport,
    input: impl Into<Source>,
    splits: &[super::xapk::Split],
    options: Option<&FieldsOptions>,
) {
    let Some(options) = options else {
        return;
    };
    let reread = Reread::open(&report.elfs, input.into(), splits);
    let named = options.elf.as_deref();
    let label = named.unwrap_or("*");
    self::disasm::silence_panics(|| {
        let mut matched = false;
        for elf in &report.elfs {
            let wanted = match named {
                Some(path) => path == elf.path,
                None => elf.machine == "aarch64",
            };
            if !wanted {
                continue;
            }
            matched = true;
            let outcome = match reread.bytes(elf) {
                Ok(bytes) => self::fields::run(&bytes, elf, options),
                Err(why) => Err(why),
            };
            match outcome {
                Ok(found) => report.fields.push(found),
                Err(why) => {
                    let message = format!("fields {label} ({}) : {why}", elf.path);
                    report.errors.push(message);
                }
            }
        }
        if !matched {
            let why = match named {
                Some(_) => "aucun ELF de ce chemin",
                None => "aucun ELF AArch64",
            };
            report.errors.push(format!("fields {label} : {why}"));
        }
    });
}

/// `--native-vcalls`: indirect calls through a method-table slot in each
/// selected ELF, bytes read again as for [`add_listings`]. `*` selects the
/// AArch64 ELFs; none is an error.
pub fn add_vcalls(
    report: &mut NativeReport,
    input: impl Into<Source>,
    splits: &[super::xapk::Split],
    options: Option<&VcallsOptions>,
) {
    let Some(options) = options else {
        return;
    };
    let reread = Reread::open(&report.elfs, input.into(), splits);
    let named = options.elf.as_deref();
    let label = named.unwrap_or("*");
    self::disasm::silence_panics(|| {
        let mut matched = false;
        for elf in &report.elfs {
            let wanted = match named {
                Some(path) => path == elf.path,
                None => elf.machine == "aarch64",
            };
            if !wanted {
                continue;
            }
            matched = true;
            let outcome = match reread.bytes(elf) {
                Ok(bytes) => self::vcalls::run(&bytes, elf, options),
                Err(why) => Err(why),
            };
            match outcome {
                Ok(found) => report.vcalls.push(found),
                Err(why) => {
                    let message = format!("vcalls {label} ({}) : {why}", elf.path);
                    report.errors.push(message);
                }
            }
        }
        if !matched {
            let why = match named {
                Some(_) => "no ELF at this path",
                None => "no AArch64 ELF",
            };
            report.errors.push(format!("vcalls {label} : {why}"));
        }
    });
}

/// Octets des ELF d'un rapport, relus dans l'APK, ses splits ou l'ELF brut
/// analysé.
struct Reread<'s> {
    input: Source,
    base: Option<Result<TolerantZip>>,
    splits: Vec<(&'s str, Option<Result<TolerantZip>>)>,
}

impl<'s> Reread<'s> {
    fn open(elfs: &[ElfReport], input: Source, splits: &'s [super::xapk::Split]) -> Self {
        let in_archive = elfs.iter().any(|e| e.origin != ORIGIN_RAW);
        let base = in_archive.then(|| input.tolerant());
        let splits = splits
            .iter()
            .filter(|s| s.native)
            .map(|s| (s.id.as_str(), in_archive.then(|| s.source.tolerant())))
            .collect();
        Reread {
            input,
            base,
            splits,
        }
    }

    fn bytes(&self, elf: &ElfReport) -> Result<Vec<u8>, String> {
        let zip = match elf.split.as_deref() {
            None => self.base.as_ref(),
            Some(split) => self
                .splits
                .iter()
                .find(|(label, _)| *label == split)
                .and_then(|(_, zip)| zip.as_ref()),
        };
        match (zip, elf.origin) {
            (_, ORIGIN_RAW) => self.input.read_all().map_err(|e| format!("{e:#}")),
            (Some(Ok(zip)), _) => zip.read_by_name(&elf.path).map_err(|e| format!("{e:#}")),
            (Some(Err(e)), _) => Err(format!("archive illisible ({e:#})")),
            (None, _) => Err("archive non ouverte".to_string()),
        }
    }
}

fn analyze_elf(path: &str, bytes: &[u8]) -> ElfReport {
    analyze_elf_as(path, origin_of(path), bytes)
}

fn analyze_elf_as(path: &str, origin: &'static str, bytes: &[u8]) -> ElfReport {
    let mut report = ElfReport::with_origin(path, origin, bytes);
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| inspect(bytes, &mut report)));
    let failure = match outcome {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(e.to_string()),
        Err(_) => Some("panique pendant l'analyse".to_string()),
    };
    if let Some(reason) = failure {
        report.anomalies.push(format!("elf_unreadable: {reason}"));
    }
    report
}

impl ElfReport {
    #[cfg(test)]
    fn new(path: &str, bytes: &[u8]) -> Self {
        Self::with_origin(path, origin_of(path), bytes)
    }

    fn with_origin(path: &str, origin: &'static str, bytes: &[u8]) -> Self {
        let abi = declared_abi(path);
        let arch = parse_elf_header(bytes);
        let abi_mismatch = match (&abi, arch) {
            (Some(abi), Some(arch)) => is_mismatch(abi, arch),
            _ => false,
        };
        let machine = match arch {
            Some(a) => a.machine.label(),
            None => "unknown".to_string(),
        };
        let bits = match arch.map(|a| a.bits) {
            Some(Bits::B32) => 32,
            Some(Bits::B64) => 64,
            None => 0,
        };
        let endian = match arch.map(|a| a.endian) {
            Some(Endian::Little) => "little",
            Some(Endian::Big) => "big",
            None => "unknown",
        };
        let mut anomalies = Vec::new();
        if abi_mismatch {
            anomalies.push(format!(
                "abi_mismatch: ELF {machine} {bits} bits dans {path}"
            ));
        }
        if origin != ORIGIN_LIB && origin != ORIGIN_RAW {
            anomalies.push(format!("elf_outside_lib: {origin}"));
        }
        ElfReport {
            path: path.to_string(),
            split: None,
            origin,
            sha256: format!("{:x}", Sha256::digest(bytes)),
            size: bytes.len() as u64,
            machine,
            bits,
            endian,
            declared_abi: abi.map(|a| a.label()),
            abi_mismatch,
            elf_type: "other",
            pie: false,
            stripped: false,
            interp: None,
            sections: Vec::new(),
            segments: Vec::new(),
            needed: Vec::new(),
            soname: None,
            init: None,
            init_array_count: 0,
            imports: Imports::default(),
            exports_count: 0,
            jni: JniInfo::default(),
            strings: Strings::default(),
            anomalies,
            disasm: None,
            string_index: None,
            string_index_mode: None,
        }
    }
}

fn origin_of(path: &str) -> &'static str {
    if path.starts_with("lib/") {
        ORIGIN_LIB
    } else if path.starts_with("assets/") {
        "assets"
    } else if path.starts_with("res/raw/") {
        "res_raw"
    } else {
        "other"
    }
}

fn declared_abi(path: &str) -> Option<Abi> {
    let mut parts = path.split('/');
    if parts.next() != Some("lib") {
        return None;
    }
    let dir = parts.next()?;
    parts.next()?;
    Some(Abi::from_dir(dir))
}

fn is_mismatch(abi: &Abi, arch: ElfArch) -> bool {
    match expected_arch(abi) {
        Some((machine, bits)) => {
            !matches!(arch.machine, Machine::Unknown(_))
                && (arch.machine != machine || arch.bits != bits)
        }
        None => false,
    }
}

struct Segment {
    p_type: u32,
    flags: u32,
    vaddr: u64,
    memsz: u64,
    offset: u64,
    filesz: u64,
}

impl Segment {
    fn has(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }

    fn in_file(&self, at: u64) -> bool {
        at.checked_sub(self.vaddr).is_some_and(|d| d < self.filesz)
    }

    fn in_memory(&self, at: u64) -> bool {
        at.checked_sub(self.vaddr).is_some_and(|d| d < self.memsz)
    }
}

pub(super) struct Section {
    pub(super) name: String,
    pub(super) sh_type: u32,
    pub(super) flags: u64,
    pub(super) addr: u64,
    pub(super) offset: u64,
    pub(super) size: u64,
}

impl Section {
    pub(super) fn has(&self, flag: u32) -> bool {
        self.flags & u64::from(flag) != 0
    }

    pub(super) fn has_file_data(&self) -> bool {
        self.sh_type != elf::SHT_NOBITS
    }
}

pub(super) struct DynSymbol {
    pub(super) name: String,
    pub(super) defined: bool,
    bind: u8,
    pub(super) value: u64,
    pub(super) size: u64,
    func: bool,
}

struct Region<'a> {
    vaddr: u64,
    bytes: &'a [u8],
    read_only: bool,
}

/// L'ELF tel que le voit le chargeur : octets du fichier, segments, et sections
/// quand elles sont lisibles.
pub(super) struct Image<'a> {
    pub(super) data: &'a [u8],
    pub(super) ptr_size: u64,
    big_endian: bool,
    machine: u16,
    segments: Vec<Segment>,
    pub(super) sections: Vec<Section>,
}

impl Image<'_> {
    fn bytes_at(&self, offset: u64, size: u64) -> Option<&[u8]> {
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(usize::try_from(size).ok()?)?;
        self.data.get(start..end)
    }

    pub(super) fn offset_of(&self, vaddr: u64) -> Option<u64> {
        for s in &self.segments {
            if s.p_type == elf::PT_LOAD && s.in_file(vaddr) {
                return s.offset.checked_add(vaddr - s.vaddr);
            }
        }
        None
    }

    fn word_at(&self, vaddr: u64) -> Option<u64> {
        let bytes = self.bytes_at(self.offset_of(vaddr)?, self.ptr_size)?;
        read_uint(bytes, self.big_endian)
    }

    fn cstr_at(&self, vaddr: u64, max_len: usize) -> Option<&str> {
        let start = usize::try_from(self.offset_of(vaddr)?).ok()?;
        let tail = self.data.get(start..)?;
        let window = &tail[..tail.len().min(max_len + 1)];
        let len = window.iter().position(|&b| b == 0)?;
        if len == 0 {
            return None;
        }
        std::str::from_utf8(&window[..len]).ok()
    }

    fn is_exec(&self, vaddr: u64) -> bool {
        self.segments
            .iter()
            .any(|s| s.p_type == elf::PT_LOAD && s.has(elf::PF_X) && s.in_memory(vaddr))
    }

    /// Sections allouées non exécutables ; à défaut, segments LOAD.
    fn data_regions(&self, with_exec_segments: bool) -> Vec<Region<'_>> {
        let mut regions = Vec::new();
        for s in &self.sections {
            if !s.has(elf::SHF_ALLOC) || s.has(elf::SHF_EXECINSTR) || !s.has_file_data() {
                continue;
            }
            if let Some(bytes) = self.bytes_at(s.offset, s.size) {
                regions.push(Region {
                    vaddr: s.addr,
                    bytes,
                    read_only: !s.has(elf::SHF_WRITE),
                });
            }
        }
        if !regions.is_empty() {
            return regions;
        }
        for s in &self.segments {
            if s.p_type != elf::PT_LOAD || (s.has(elf::PF_X) && !with_exec_segments) {
                continue;
            }
            if let Some(bytes) = self.bytes_at(s.offset, s.filesz) {
                regions.push(Region {
                    vaddr: s.vaddr,
                    bytes,
                    read_only: !s.has(elf::PF_W),
                });
            }
        }
        regions
    }
}

pub(super) struct Parsed<'a> {
    pub(super) image: Image<'a>,
    e_type: u16,
    entry: u64,
    dynamic: Option<Vec<(u64, u64)>>,
    pub(super) symbols: Vec<DynSymbol>,
    /// `.symtab`, quand l'ELF n'est pas strippé.
    pub(super) local_symbols: Vec<DynSymbol>,
    pub(super) anomalies: Vec<String>,
}

pub(super) fn parse_elf(data: &[u8]) -> object::read::Result<Parsed<'_>> {
    if data.get(4) == Some(&elf::ELFCLASS64) {
        parse_with(elf::FileHeader64::<Endianness>::parse(data)?, data)
    } else {
        parse_with(elf::FileHeader32::<Endianness>::parse(data)?, data)
    }
}

fn parse_with<'a, Elf>(header: &'a Elf, data: &'a [u8]) -> object::read::Result<Parsed<'a>>
where
    Elf: FileHeader<Endian = Endianness>,
{
    let endian = header.endian()?;
    let mut anomalies = Vec::new();

    let mut segments = Vec::new();
    let mut dynamic = None;
    for phdr in header.program_headers(endian, data)? {
        let segment = Segment {
            p_type: phdr.p_type(endian),
            flags: phdr.p_flags(endian),
            vaddr: phdr.p_vaddr(endian).into(),
            memsz: phdr.p_memsz(endian).into(),
            offset: phdr.p_offset(endian).into(),
            filesz: phdr.p_filesz(endian).into(),
        };
        if segment.p_type == elf::PT_DYNAMIC && dynamic.is_none() {
            match phdr.dynamic(endian, data) {
                Ok(entries) => dynamic = entries.map(|e| dyn_pairs::<Elf>(e, endian)),
                Err(e) => note(&mut anomalies, "dynamic_unreadable", e),
            }
        }
        segments.push(segment);
    }

    let mut sections = Vec::new();
    let mut symbols = Vec::new();
    let mut local_symbols = Vec::new();
    match header.sections(endian, data) {
        Ok(table) if table.is_empty() => {
            note(&mut anomalies, "section_headers_absent", "table vide");
        }
        Ok(table) => {
            for sh in table.iter() {
                let name = table.section_name(endian, sh).unwrap_or_default();
                sections.push(Section {
                    name: String::from_utf8_lossy(name).into_owned(),
                    sh_type: sh.sh_type(endian),
                    flags: sh.sh_flags(endian).into(),
                    addr: sh.sh_addr(endian).into(),
                    offset: sh.sh_offset(endian).into(),
                    size: sh.sh_size(endian).into(),
                });
            }
            match read_symbols(&table, endian, data, elf::SHT_DYNSYM) {
                Ok(list) => symbols = list,
                Err(e) => note(&mut anomalies, "section_headers_incoherent", e),
            }
            if let Ok(list) = read_symbols(&table, endian, data, elf::SHT_SYMTAB) {
                local_symbols = list;
            }
        }
        Err(e) => note(&mut anomalies, "section_headers_invalid", e),
    }
    symbols.sort_by(|a, b| a.name.cmp(&b.name));

    let image = Image {
        data,
        ptr_size: if header.is_type_64() { 8 } else { 4 },
        big_endian: header.is_big_endian(),
        machine: header.e_machine(endian),
        segments,
        sections,
    };
    Ok(Parsed {
        image,
        e_type: header.e_type(endian),
        entry: header.e_entry(endian).into(),
        dynamic,
        symbols,
        local_symbols,
        anomalies,
    })
}

fn read_symbols<'data, Elf>(
    table: &SectionTable<'data, Elf>,
    endian: Endianness,
    data: &'data [u8],
    sh_type: u32,
) -> object::read::Result<Vec<DynSymbol>>
where
    Elf: FileHeader<Endian = Endianness>,
{
    let symtab = table.symbols(endian, data, sh_type)?;
    let mut symbols = Vec::new();
    for sym in symtab.iter() {
        let Ok(name) = symtab.symbol_name(endian, sym) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        symbols.push(DynSymbol {
            name: String::from_utf8_lossy(name).into_owned(),
            defined: !sym.is_undefined(endian),
            bind: sym.st_bind(),
            value: sym.st_value(endian).into(),
            size: sym.st_size(endian).into(),
            func: sym.st_type() == elf::STT_FUNC,
        });
    }
    Ok(symbols)
}

fn dyn_pairs<Elf>(entries: &[Elf::Dyn], endian: Elf::Endian) -> Vec<(u64, u64)>
where
    Elf: FileHeader<Endian = Endianness>,
{
    let mut pairs = Vec::new();
    for entry in entries {
        let tag: u64 = entry.d_tag(endian).into();
        if tag == u64::from(elf::DT_NULL) {
            break;
        }
        pairs.push((tag, entry.d_val(endian).into()));
    }
    pairs
}

fn inspect(bytes: &[u8], report: &mut ElfReport) -> object::read::Result<()> {
    let Parsed {
        image,
        e_type,
        entry,
        dynamic,
        symbols,
        anomalies,
        ..
    } = parse_elf(bytes)?;
    report.anomalies.extend(anomalies);
    report.elf_type = match e_type {
        elf::ET_EXEC => "exec",
        elf::ET_DYN => "dyn",
        elf::ET_REL => "rel",
        _ => "other",
    };
    report.pie = e_type == elf::ET_DYN;
    report.stripped = !image.sections.iter().any(|s| s.sh_type == elf::SHT_SYMTAB);
    for s in &image.segments {
        if s.p_type == elf::PT_INTERP {
            report.interp = image.bytes_at(s.offset, s.filesz).map(c_string);
        }
    }
    if entry != 0 && e_type != elf::ET_REL && !image.is_exec(entry) {
        note(&mut report.anomalies, "entry_outside_exec", hex(entry));
    }

    describe_segments(&image, report);
    describe_sections(&image, report);
    if let Some(entries) = &dynamic {
        describe_dynamic(&image, entries, report);
    }
    describe_symbols(&symbols, image.machine == elf::EM_ARM, report);

    let tables = match &dynamic {
        Some(entries) => dynamic_relocs(&image, entries, &mut report.anomalies),
        None => section_relocs(&image, &mut report.anomalies),
    };
    let slots = relocated_slots(&image, &tables, &mut report.anomalies);
    report.jni.registered = scan_jni_tables(&image, &slots);
    report.jni.swig_director_upcalls = scan_swig_tables(&image, &slots);
    report.jni.registernatives_string = has_registernatives(&image);
    report.jni.jni_registration = registration_status(&report.jni);
    describe_strings(&image, &mut report.strings);
    Ok(())
}

fn describe_segments(image: &Image, report: &mut ElfReport) {
    let anomalies = &mut report.anomalies;
    for s in &image.segments {
        if s.p_type == elf::PT_LOAD && s.has(elf::PF_W) && s.has(elf::PF_X) {
            note(anomalies, "segment_wx", hex(s.vaddr));
        }
        report.segments.push(SegmentInfo {
            kind: segment_type(s.p_type),
            flags: segment_flags(s.flags),
            vaddr: hex(s.vaddr),
            size: s.memsz,
        });
    }
}

fn describe_sections(image: &Image, report: &mut ElfReport) {
    let anomalies = &mut report.anomalies;
    for s in &image.sections {
        if s.sh_type == elf::SHT_NULL {
            continue;
        }
        let content = if s.has_file_data() {
            image.bytes_at(s.offset, s.size)
        } else {
            Some(&[][..])
        };
        if content.is_none() {
            note(anomalies, "section_headers_incoherent", s.name.as_str());
        }
        let entropy = content.map_or(0.0, shannon_entropy);
        let exec = s.has(elf::SHF_EXECINSTR);
        if exec && s.has(elf::SHF_WRITE) {
            note(anomalies, "section_wx", s.name.as_str());
        }
        if exec && entropy > PACKING_ENTROPY {
            let detail = format!("{} {entropy:.2}", s.name);
            note(anomalies, "high_entropy_exec", detail);
        }
        report.sections.push(SectionInfo {
            name: s.name.clone(),
            size: s.size,
            flags: section_flags(s),
            entropy: round3(entropy),
        });
    }
}

fn describe_dynamic(image: &Image, dynamic: &[(u64, u64)], report: &mut ElfReport) {
    let strtab = dyn_tag(dynamic, elf::DT_STRTAB);
    for &(tag, value) in dynamic {
        if tag != u64::from(elf::DT_NEEDED) {
            continue;
        }
        let name = match dyn_string(image, strtab, value) {
            Some(name) => name,
            None => format!("?{value:#x}"),
        };
        report.needed.push(name);
    }
    if let Some(offset) = dyn_tag(dynamic, elf::DT_SONAME) {
        report.soname = dyn_string(image, strtab, offset);
    }
    report.init = dyn_tag(dynamic, elf::DT_INIT).map(hex);
    if let Some(size) = dyn_tag(dynamic, elf::DT_INIT_ARRAYSZ) {
        report.init_array_count = size / image.ptr_size;
    }
}

fn dyn_tag(dynamic: &[(u64, u64)], tag: u32) -> Option<u64> {
    let tag = u64::from(tag);
    dynamic.iter().find(|e| e.0 == tag).map(|e| e.1)
}

fn dyn_string(image: &Image, strtab: Option<u64>, offset: u64) -> Option<String> {
    let at = strtab?.checked_add(offset)?;
    image.cstr_at(at, MAX_DYNSTR_LEN).map(str::to_string)
}

fn describe_symbols(symbols: &[DynSymbol], arm32: bool, report: &mut ElfReport) {
    let mut malformed = Vec::new();
    for sym in symbols {
        if !sym.defined {
            report.imports.add(&sym.name);
            continue;
        }
        if !matches!(sym.bind, elf::STB_GLOBAL | elf::STB_WEAK) {
            continue;
        }
        report.exports_count += 1;
        if JNI_EXPORTS.split_whitespace().any(|n| n == sym.name) {
            report.imports.jni.push(sym.name.clone());
        }
        if !sym.name.starts_with("Java_") {
            continue;
        }
        match demangle_jni(&sym.name) {
            Some(mut export) => {
                export.address = if arm32 { sym.value & !1 } else { sym.value };
                report.jni.static_exports.push(export);
            }
            None => malformed.push(sym.name.clone()),
        }
    }
    for name in malformed {
        note(&mut report.anomalies, "jni_export_malformed", name);
    }
    report.jni.jni_onload = report.imports.jni.iter().any(|n| n == "JNI_OnLoad");
}

fn registration_status(jni: &JniInfo) -> &'static str {
    if !jni.registered.is_empty() {
        "tables_found"
    } else if jni.jni_onload {
        "unresolved"
    } else {
        "none"
    }
}

#[derive(Clone, Copy)]
enum RelocFormat {
    Rel,
    Rela,
    Relr,
}

struct RelocTable {
    format: RelocFormat,
    offset: u64,
    size: u64,
    origin: String,
}

fn dynamic_relocs(
    image: &Image,
    dynamic: &[(u64, u64)],
    anomalies: &mut Vec<String>,
) -> Vec<RelocTable> {
    let mut tables = Vec::new();
    for (address_tag, size_tag, format) in RELOC_TAGS {
        let Some(address) = dyn_tag(dynamic, address_tag) else {
            continue;
        };
        let Some(offset) = image.offset_of(address) else {
            let detail = format!("d_tag {address_tag:#x}, adresse {address:#x}");
            note(anomalies, "relocation_unreadable", detail);
            continue;
        };
        tables.push(RelocTable {
            format,
            offset,
            size: dyn_tag(dynamic, size_tag).unwrap_or(0),
            origin: format!("d_tag {address_tag:#x}"),
        });
    }
    for (tag, label) in PACKED_TAGS {
        if dyn_tag(dynamic, tag).is_some() {
            note(anomalies, "relocation_unsupported", label);
        }
    }
    tables
}

fn section_relocs(image: &Image, anomalies: &mut Vec<String>) -> Vec<RelocTable> {
    let mut tables = Vec::new();
    for s in &image.sections {
        let format = match s.sh_type {
            elf::SHT_RELA => RelocFormat::Rela,
            elf::SHT_REL => RelocFormat::Rel,
            elf::SHT_RELR | SHT_ANDROID_RELR => RelocFormat::Relr,
            SHT_ANDROID_REL | SHT_ANDROID_RELA => {
                note(anomalies, "relocation_unsupported", s.name.as_str());
                continue;
            }
            _ => continue,
        };
        if !s.has(elf::SHF_ALLOC) {
            continue;
        }
        tables.push(RelocTable {
            format,
            offset: s.offset,
            size: s.size,
            origin: s.name.clone(),
        });
    }
    tables
}

/// Emplacement → valeur après relocation relative, base de chargement 0.
fn relocated_slots(
    image: &Image,
    tables: &[RelocTable],
    anomalies: &mut Vec<String>,
) -> HashMap<u64, u64> {
    let mut slots = HashMap::new();
    if tables.is_empty() {
        return slots;
    }
    let machine = image.machine;
    let Some(relative) = relative_type(machine) else {
        let detail = format!("type RELATIVE non modélisé pour e_machine {machine}");
        note(anomalies, "relocation_unsupported", detail);
        return slots;
    };
    let word = image.ptr_size as usize;
    for table in tables {
        let Some(bytes) = image.bytes_at(table.offset, table.size) else {
            note(anomalies, "relocation_unreadable", table.origin.as_str());
            continue;
        };
        let words: Vec<u64> = bytes
            .chunks_exact(word)
            .filter_map(|w| read_uint(w, image.big_endian))
            .collect();
        match table.format {
            RelocFormat::Rela => {
                for entry in words.as_chunks::<3>().0 {
                    if reloc_type(entry[1], image.ptr_size) == relative {
                        slots.insert(entry[0], entry[2]);
                    }
                }
            }
            RelocFormat::Rel => {
                for entry in words.as_chunks::<2>().0 {
                    if reloc_type(entry[1], image.ptr_size) != relative {
                        continue;
                    }
                    if let Some(value) = image.word_at(entry[0]) {
                        slots.insert(entry[0], value);
                    }
                }
            }
            RelocFormat::Relr => apply_relr(image, &words, &mut slots),
        }
    }
    slots
}

/// RELR : une adresse paire reloge cet emplacement ; un mot impair est une
/// bitmap des emplacements qui suivent. L'addend est lu en place.
fn apply_relr(image: &Image, words: &[u64], slots: &mut HashMap<u64, u64>) {
    let ps = image.ptr_size;
    let mut next = 0u64;
    for &entry in words {
        if entry & 1 == 0 {
            relocate_in_place(image, entry, slots);
            next = entry.wrapping_add(ps);
            continue;
        }
        let mut bitmap = entry >> 1;
        let mut at = next;
        while bitmap != 0 {
            if bitmap & 1 == 1 {
                relocate_in_place(image, at, slots);
            }
            bitmap >>= 1;
            at = at.wrapping_add(ps);
        }
        next = next.wrapping_add((ps * 8 - 1) * ps);
    }
}

fn relocate_in_place(image: &Image, at: u64, slots: &mut HashMap<u64, u64>) {
    if let Some(value) = image.word_at(at) {
        slots.insert(at, value);
    }
}

fn relative_type(machine: u16) -> Option<u32> {
    match machine {
        elf::EM_AARCH64 => Some(elf::R_AARCH64_RELATIVE),
        elf::EM_ARM => Some(elf::R_ARM_RELATIVE),
        elf::EM_X86_64 => Some(elf::R_X86_64_RELATIVE),
        elf::EM_386 => Some(elf::R_386_RELATIVE),
        elf::EM_RISCV => Some(elf::R_RISCV_RELATIVE),
        _ => None,
    }
}

fn reloc_type(info: u64, ptr_size: u64) -> u32 {
    if ptr_size == 8 {
        (info & 0xffff_ffff) as u32
    } else {
        (info & 0xff) as u32
    }
}

fn scan_jni_tables(image: &Image, slots: &HashMap<u64, u64>) -> Vec<RegisteredMethod> {
    let stride = 3 * image.ptr_size;
    let mut found = Vec::new();
    for region in image.data_regions(false) {
        let end = region.vaddr.saturating_add(region.bytes.len() as u64);
        let mut at = region
            .vaddr
            .checked_next_multiple_of(image.ptr_size)
            .unwrap_or(u64::MAX);
        while at.saturating_add(stride) <= end {
            let Some(mut entry) = jni_entry_at(image, slots, at) else {
                at += image.ptr_size;
                continue;
            };
            let table = hex(at);
            loop {
                entry.table_offset = table.clone();
                found.push(entry);
                at += stride;
                if at.saturating_add(stride) > end {
                    break;
                }
                match jni_entry_at(image, slots, at) {
                    Some(next) => entry = next,
                    None => break,
                }
            }
        }
    }
    found
}

/// Un nom `SwigDirector_*` est refusé : sur une table SWIG `{method,
/// signature}` lue par pas de trois pointeurs, fnPtr serait le nom de l'entrée
/// suivante, exécutable quand .rodata partage le segment du code.
fn jni_entry_at(image: &Image, slots: &HashMap<u64, u64>, at: u64) -> Option<RegisteredMethod> {
    let ps = image.ptr_size;
    let name = image.cstr_at(pointer(image, slots, at)?, MAX_NAME_LEN)?;
    if !is_java_identifier(name) || name.starts_with(SWIG_DIRECTOR_PREFIX) {
        return None;
    }
    let signature = image.cstr_at(pointer(image, slots, at + ps)?, MAX_SIGNATURE_LEN)?;
    if !is_jni_signature(signature) {
        return None;
    }
    let raw = pointer(image, slots, at + 2 * ps)?;
    let thumb = image.machine == elf::EM_ARM && raw & 1 == 1;
    let function = if thumb { raw & !1 } else { raw };
    if function == 0 || !image.is_exec(function) {
        return None;
    }
    Some(RegisteredMethod {
        name: name.to_string(),
        signature: signature.to_string(),
        fn_offset: hex(function),
        table_offset: String::new(),
        thumb,
    })
}

/// Tables `{method, signature}` de directors SWIG, par pas de deux pointeurs ;
/// des entrées consécutives forment une même table.
fn scan_swig_tables(image: &Image, slots: &HashMap<u64, u64>) -> Vec<SwigUpcall> {
    let ps = image.ptr_size;
    let stride = 2 * ps;
    let mut found = Vec::new();
    for region in image.data_regions(false) {
        let end = region.vaddr.saturating_add(region.bytes.len() as u64);
        let mut at = region
            .vaddr
            .checked_next_multiple_of(ps)
            .unwrap_or(u64::MAX);
        let mut table = None;
        while at.saturating_add(stride) <= end {
            let Some((name, signature)) = swig_upcall_at(image, slots, at) else {
                table = None;
                at += ps;
                continue;
            };
            let table_offset = table.get_or_insert_with(|| hex(at)).clone();
            found.push(SwigUpcall {
                name,
                signature,
                table_offset,
            });
            at += stride;
        }
    }
    found
}

fn swig_upcall_at(image: &Image, slots: &HashMap<u64, u64>, at: u64) -> Option<(String, String)> {
    let name = image.cstr_at(pointer(image, slots, at)?, MAX_NAME_LEN)?;
    if !name.starts_with(SWIG_DIRECTOR_PREFIX) || !is_java_identifier(name) {
        return None;
    }
    let at = at + image.ptr_size;
    let signature = image.cstr_at(pointer(image, slots, at)?, MAX_SIGNATURE_LEN)?;
    if !is_jni_signature(signature) {
        return None;
    }
    Some((name.to_string(), signature.to_string()))
}

fn pointer(image: &Image, slots: &HashMap<u64, u64>, at: u64) -> Option<u64> {
    slots.get(&at).copied().or_else(|| image.word_at(at))
}

fn has_registernatives(image: &Image) -> bool {
    let needle: &[u8] = b"RegisterNatives";
    for region in image.data_regions(true) {
        if region.read_only && region.bytes.windows(needle.len()).any(|w| w == needle) {
            return true;
        }
    }
    false
}

fn describe_strings(image: &Image, strings: &mut Strings) {
    let mut seen = HashSet::new();
    for region in image.data_regions(true) {
        for text in text_runs(region.bytes) {
            if seen.insert(text) {
                classify_string(text, strings);
            }
        }
    }
}

fn text_runs(bytes: &[u8]) -> Vec<&str> {
    let mut out = Vec::new();
    for run in bytes.split(|&b| !is_text_byte(b)) {
        match std::str::from_utf8(run) {
            Ok(text) => out.push(text),
            Err(_) => {
                for ascii in run.split(|b| !b.is_ascii()) {
                    out.extend(std::str::from_utf8(ascii).ok());
                }
            }
        }
    }
    out.retain(|t| t.chars().count() >= MIN_STRING_CHARS);
    out
}

fn is_text_byte(b: u8) -> bool {
    b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80
}

fn classify_string(s: &str, out: &mut Strings) {
    if s.starts_with('/') {
        out.paths.push(s);
    }
    if has_url(s) {
        out.urls.push(s);
    }
    if has_ipv4(s) {
        out.ips.push(s);
    }
    if has_shell_command(s) {
        out.shell.push(s);
    }
    if is_java_class(s) {
        out.java_classes.push(s);
    }
    if is_jni_signature(s) {
        out.jni_signatures.push(s);
    }
}

fn has_url(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut from = 0;
    while let Some(found) = s[from..].find("://") {
        let at = from + found;
        let start = bytes[..at]
            .iter()
            .rposition(|&b| !is_scheme_byte(b))
            .map_or(0, |p| p + 1);
        let scheme = &bytes[start..at];
        if scheme.len() >= 2 && scheme[0].is_ascii_alphabetic() {
            return true;
        }
        from = at + 3;
    }
    false
}

fn is_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

fn has_ipv4(s: &str) -> bool {
    s.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .any(|token| token.parse::<Ipv4Addr>().is_ok())
}

fn has_shell_command(s: &str) -> bool {
    for command in SHELL_COMMANDS.split_whitespace() {
        for (at, _) in s.match_indices(command) {
            let followed = s[at + command.len()..].starts_with(' ');
            let preceded = s[..at]
                .chars()
                .next_back()
                .is_none_or(|c| SHELL_BOUNDARIES.contains(c));
            if followed && preceded {
                return true;
            }
        }
    }
    false
}

fn is_java_class(s: &str) -> bool {
    let body = s
        .strip_prefix('L')
        .and_then(|b| b.strip_suffix(';'))
        .unwrap_or(s);
    let rooted = JAVA_PACKAGE_ROOTS
        .split_whitespace()
        .any(|root| body.len() > root.len() && body.starts_with(root));
    rooted
        && !body.ends_with('/')
        && !body.contains("//")
        && body.chars().all(is_internal_name_char)
}

fn is_internal_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '/')
}

/// Catégorie d'un symbole importé, `None` s'il est hors table.
pub fn import_category(symbol: &str) -> Option<&'static str> {
    IMPORT_CATEGORIES
        .iter()
        .find(|(_, patterns)| {
            patterns
                .split_whitespace()
                .any(|p| symbol_matches(p, symbol))
        })
        .map(|&(category, _)| category)
}

fn symbol_matches(pattern: &str, symbol: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => symbol.starts_with(prefix),
        None => symbol == pattern,
    }
}

/// Entropie de Shannon, en bits par octet (0 à 8).
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let n = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in counts.iter().filter(|&&c| c > 0) {
        let count = count as f64;
        entropy += count / n * (n / count).log2();
    }
    entropy
}

/// Descripteur complet de méthode, selon la grammaire de [`legend`].
pub fn is_jni_signature(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'(') {
        return false;
    }
    let mut at = 1;
    while bytes.get(at) != Some(&b')') {
        match jni_type_end(bytes, at) {
            Some(end) => at = end,
            None => return false,
        }
    }
    jni_type_end(bytes, at + 1) == Some(bytes.len())
}

fn jni_type_end(bytes: &[u8], mut at: usize) -> Option<usize> {
    while bytes.get(at) == Some(&b'[') {
        at += 1;
    }
    match bytes.get(at)? {
        b'Z' | b'B' | b'C' | b'S' | b'I' | b'J' | b'F' | b'D' | b'V' => Some(at + 1),
        b'L' => {
            let len = bytes.get(at + 1..)?.iter().position(|&b| b == b';')?;
            (len > 0).then_some(at + len + 2)
        }
        _ => None,
    }
}

fn is_java_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_alphabetic() || c == '_' || c == '$' => {}
        _ => return false,
    }
    chars.all(|c| c.is_alphanumeric() || c == '_' || c == '$')
}

enum Token {
    Unit(u16),
    Separator,
    SignatureStart,
}

fn jni_tokens(mangled: &[u8]) -> Option<Vec<Token>> {
    let mut tokens = Vec::new();
    let mut at = 0;
    while let Some(&b) = mangled.get(at) {
        if b != b'_' {
            if !b.is_ascii_alphanumeric() {
                return None;
            }
            tokens.push(Token::Unit(u16::from(b)));
            at += 1;
            continue;
        }
        let (token, width) = match mangled.get(at + 1) {
            Some(b'0') => (Token::Unit(hex_unit(mangled.get(at + 2..at + 6)?)?), 6),
            Some(b'1') => (Token::Unit(u16::from(b'_')), 2),
            Some(b'2') => (Token::Unit(u16::from(b';')), 2),
            Some(b'3') => (Token::Unit(u16::from(b'[')), 2),
            Some(b'_') => (Token::SignatureStart, 2),
            Some(_) => (Token::Separator, 1),
            None => return None,
        };
        tokens.push(token);
        at += width;
    }
    Some(tokens)
}

fn hex_unit(digits: &[u8]) -> Option<u16> {
    if !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u16::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
}

/// Démangle un export `Java_*` selon les règles JNI. `None` si le symbole ne
/// les respecte pas.
pub fn demangle_jni(symbol: &str) -> Option<StaticExport> {
    let tokens = jni_tokens(symbol.strip_prefix("Java_")?.as_bytes())?;
    let mut parts: Vec<Vec<u16>> = vec![Vec::new()];
    let mut signature: Option<Vec<u16>> = None;
    for token in tokens {
        match token {
            Token::SignatureStart if signature.is_none() => signature = Some(Vec::new()),
            Token::SignatureStart => return None,
            Token::Separator => match signature.as_mut() {
                Some(units) => units.push(u16::from(b'/')),
                None => parts.push(Vec::new()),
            },
            Token::Unit(unit) => match signature.as_mut() {
                Some(units) => units.push(unit),
                None => parts.last_mut()?.push(unit),
            },
        }
    }
    let method = parts.pop()?;
    if parts.is_empty() || method.is_empty() || parts.iter().any(Vec::is_empty) {
        return None;
    }
    let mut class = String::from("L");
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            class.push('/');
        }
        class.push_str(&String::from_utf16(part).ok()?);
    }
    class.push(';');
    let signature = match signature {
        Some(units) => Some(format!("({})", String::from_utf16(&units).ok()?)),
        None => None,
    };
    Some(StaticExport {
        symbol: symbol.to_string(),
        class,
        method: String::from_utf16(&method).ok()?,
        signature,
        address: 0,
    })
}

fn declared_natives(apk: &Source, errors: &mut Vec<String>) -> Option<Vec<NativeMethod>> {
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| read_natives(apk)));
    match outcome {
        Ok(Ok((natives, mut problems))) => {
            errors.append(&mut problems);
            Some(natives)
        }
        Ok(Err(e)) => {
            errors.push(format!("dex {apk}: {e:#} ; source ignorée"));
            None
        }
        Err(_) => {
            errors.push(format!(
                "dex {apk}: panique pendant le parsing ; source ignorée"
            ));
            None
        }
    }
}

/// Union des listes, dans l'ordre des sources ; un doublon (même classe, nom et
/// signature) garde sa première occurrence.
pub fn merge_natives(lists: Vec<Vec<NativeMethod>>) -> Vec<NativeMethod> {
    let mut seen = HashSet::new();
    let mut merged = Vec::new();
    for native in lists.into_iter().flatten() {
        if seen.insert(native.java()) {
            merged.push(native);
        }
    }
    merged
}

/// `apk` : APK, ou DEX brut reconnu à son magic.
fn read_natives(apk: &Source) -> Result<(Vec<NativeMethod>, Vec<String>)> {
    let files = match apk.sniff() {
        Some(super::dyn_entrypoints::InputKind::Dex) => {
            let name = apk.as_path().and_then(Path::file_name);
            vec![super::DexBlob {
                name: name.map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
                bytes: apk.read_all()?,
            }]
        }
        _ => super::read_dex_files(apk)?,
    };
    let mut problems = Vec::new();
    let mut seen = HashSet::new();
    let mut natives = Vec::new();
    for file in &files {
        let label = &file.name;
        let dex = match DexBin::from_bytes(&file.bytes, label) {
            Ok(dex) => dex,
            Err(e) => {
                problems.push(format!("{label}: DEX illisible ({e:#})"));
                continue;
            }
        };
        let mut skipped = 0usize;
        for class in dex.classes() {
            let Ok(class) = class else {
                skipped += 1;
                continue;
            };
            for method in class.methods.iter().filter(|m| m.is_native) {
                let native = NativeMethod {
                    class: class.descriptor.to_string(),
                    name: method.name.to_string(),
                    params: format!("({})", method.params.concat()),
                    ret: method.return_type.to_string(),
                };
                if seen.insert(native.java()) {
                    natives.push(native);
                }
            }
        }
        if skipped > 0 {
            problems.push(format!("{label}: {skipped} classe(s) illisible(s)"));
        }
    }
    Ok((natives, problems))
}

/// Relie les méthodes natives du DEX aux exports `Java_*` et aux tables
/// `JNINativeMethod` des ELF d'origine `lib` ou `raw`. Une ligne par couple
/// (méthode, ELF) lié, une ligne `declared_unbound` par méthode sans liaison, une
/// ligne `native_unclaimed` par export ou entrée de table sans méthode.
pub fn bind(natives: &[NativeMethod], elfs: &[ElfReport]) -> Vec<Binding> {
    let bound = |e: &&ElfReport| e.origin == ORIGIN_LIB || e.origin == ORIGIN_RAW;
    let libs: Vec<&ElfReport> = elfs.iter().filter(bound).collect();
    let mut homonyms: HashMap<(&str, String), Vec<String>> = HashMap::new();
    for m in natives {
        homonyms
            .entry((m.name.as_str(), m.signature()))
            .or_default()
            .push(m.java());
    }

    let mut claimed_exports = HashSet::new();
    let mut claimed_entries = HashSet::new();
    let mut rows = Vec::new();
    for m in natives {
        let java = m.java();
        let signature = m.signature();
        let before = rows.len();
        for (li, lib) in libs.iter().enumerate() {
            for (xi, export) in lib.jni.static_exports.iter().enumerate() {
                if !export.binds(m) {
                    continue;
                }
                claimed_exports.insert((li, xi));
                let at = hex(export.address);
                rows.push(Binding::found(&java, STATUS_STATIC, lib, at, Vec::new()));
            }
            for (ti, entry) in lib.jni.registered.iter().enumerate() {
                if entry.name != m.name || entry.signature != signature {
                    continue;
                }
                claimed_entries.insert((li, ti));
                let peers = homonyms.get(&(m.name.as_str(), signature.clone()));
                let (status, candidates) = match peers {
                    Some(peers) if peers.len() > 1 => (STATUS_AMBIGUOUS, peers.clone()),
                    _ => (STATUS_REGISTERED, Vec::new()),
                };
                let at = entry.fn_offset.clone();
                rows.push(Binding::found(&java, status, lib, at, candidates));
            }
        }
        if rows.len() == before {
            rows.push(Binding::unbound(java));
        }
    }

    for (li, lib) in libs.iter().enumerate() {
        for (xi, export) in lib.jni.static_exports.iter().enumerate() {
            if claimed_exports.contains(&(li, xi)) {
                continue;
            }
            let args = export.signature.as_deref().unwrap_or("");
            let java = format!("{}->{}{args}", export.class, export.method);
            let at = hex(export.address);
            rows.push(Binding::found(&java, STATUS_UNCLAIMED, lib, at, Vec::new()));
        }
        for (ti, entry) in lib.jni.registered.iter().enumerate() {
            if claimed_entries.contains(&(li, ti)) {
                continue;
            }
            let java = format!("?->{}{}", entry.name, entry.signature);
            let at = entry.fn_offset.clone();
            rows.push(Binding::found(&java, STATUS_UNCLAIMED, lib, at, Vec::new()));
        }
    }
    rows
}

/// Une méthode compte une fois, sous son meilleur statut.
pub fn summarize(binding: &[Binding], declared: usize, elf_count: usize) -> Summary {
    let mut summary = Summary {
        elf_count,
        native_methods_declared: declared,
        ..Summary::default()
    };
    let mut best: HashMap<&str, &'static str> = HashMap::new();
    for row in binding {
        if row.status == STATUS_UNCLAIMED {
            summary.unclaimed += 1;
            continue;
        }
        let status = best.entry(row.java.as_str()).or_insert(row.status);
        if rank(row.status) < rank(status) {
            *status = row.status;
        }
    }
    for status in best.values() {
        match *status {
            STATUS_STATIC => summary.bound_static += 1,
            STATUS_REGISTERED => summary.bound_registered += 1,
            STATUS_AMBIGUOUS => summary.ambiguous += 1,
            _ => summary.unbound += 1,
        }
    }
    summary
}

fn rank(status: &str) -> u8 {
    match status {
        STATUS_STATIC => 0,
        STATUS_REGISTERED => 1,
        STATUS_AMBIGUOUS => 2,
        _ => 3,
    }
}

fn note(anomalies: &mut Vec<String>, code: &str, detail: impl std::fmt::Display) {
    anomalies.push(format!("{code}: {detail}"));
}

fn hex(value: u64) -> String {
    format!("{value:#x}")
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

fn read_uint(bytes: &[u8], big_endian: bool) -> Option<u64> {
    match (bytes.len(), big_endian) {
        (4, false) => Some(u64::from(u32::from_le_bytes(bytes.try_into().ok()?))),
        (4, true) => Some(u64::from(u32::from_be_bytes(bytes.try_into().ok()?))),
        (8, false) => Some(u64::from_le_bytes(bytes.try_into().ok()?)),
        (8, true) => Some(u64::from_be_bytes(bytes.try_into().ok()?)),
        _ => None,
    }
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn segment_type(p_type: u32) -> String {
    let name = match p_type {
        elf::PT_LOAD => "LOAD",
        elf::PT_DYNAMIC => "DYNAMIC",
        elf::PT_INTERP => "INTERP",
        elf::PT_NOTE => "NOTE",
        elf::PT_PHDR => "PHDR",
        elf::PT_TLS => "TLS",
        elf::PT_GNU_EH_FRAME => "GNU_EH_FRAME",
        elf::PT_GNU_STACK => "GNU_STACK",
        elf::PT_GNU_RELRO => "GNU_RELRO",
        elf::PT_GNU_PROPERTY => "GNU_PROPERTY",
        other => return hex(u64::from(other)),
    };
    name.to_string()
}

fn segment_flags(flags: u32) -> String {
    let mut out = String::with_capacity(3);
    for (mask, letter) in [(elf::PF_R, 'r'), (elf::PF_W, 'w'), (elf::PF_X, 'x')] {
        out.push(if flags & mask != 0 { letter } else { '-' });
    }
    out
}

fn section_flags(section: &Section) -> String {
    let letters = [
        (elf::SHF_ALLOC, 'r'),
        (elf::SHF_WRITE, 'w'),
        (elf::SHF_EXECINSTR, 'x'),
    ];
    let mut out = String::new();
    for (mask, letter) in letters {
        if section.has(mask) {
            out.push(letter);
        }
    }
    out
}

const LEGEND: &str = "\
--native : analyse statique de TOUS les ELF de l'APK et liaison avec les méthodes
`native` du DEX. Ni exécution, ni émulation ; désassemblage seulement avec
--native-disasm (section DÉSASSEMBLAGE), propagation symbolique de valeurs seulement
avec --native-symex (section SYMEX), références vers des adresses seulement avec
--native-xrefs (section XREFS), mots lus à des adresses seulement avec --native-words
(section WORDS), tables de méthodes Rust seulement avec --native-vtables (section
VTABLES), chaînes référencées et étiquette par fonction seulement avec
--native-labels (section LABELS), accès du code à des décalages de structure
seulement avec --native-find (section FIND), remontée de l'origine d'une valeur
seulement avec --native-slice (section SLICE), graphe d'appels et de fabrication
de tables de méthodes seulement avec --native-async-graph (section ASYNC_GRAPH),
noms de champs des désérialiseurs seulement avec --native-fields (section FIELDS).
Indirect calls through a method-table slot only with --native-vcalls (section VCALLS).
Mode ELF brut : une entrée dont les 4 premiers octets valent 7F 45 4C 46 est
analysée seule, quelle que soit son extension ; --native-dex <APK|DEX>, répétable,
fournit les méthodes natives à lier, sans quoi binding est vide.
Mode APK : le DEX de l'APK est toujours lu ; chaque --native-dex <APK|DEX>, répétable
(DEX déballé d'un packer, APK compagnon), ajoute ses méthodes natives. Les méthodes
de toutes les sources sont fusionnées avant la liaison : même classe, même nom et
même signature = une seule méthode.

RAPPORT
  sha256          SHA-256 complet du fichier APK (du base pour un XAPK), ou de l'ELF en
                  mode brut.
  dex_available   Au moins une source de dex_sources a été lue. false en mode brut sans
                  --native-dex, ou si aucune source n'a pu être lue : binding est alors
                  vide et native_methods_declared vaut 0, sans rien dire du DEX.
  dex_sources     Sources de méthodes natives, dans l'ordre de lecture : l'APK lui-même
                  en mode APK, puis chaque --native-dex dans l'ordre de la ligne de
                  commande. Un XAPK s'y écrit <chemin du .xapk>!<entrée du base>. Vide en mode brut sans --native-dex. Une source illisible
                  reste listée, avec sa raison dans errors.
  listings[]      --native-listing seulement, absent sinon (section LISTING).
  symex[]         --native-symex seulement, absent sinon (section SYMEX).
  xrefs[]         --native-xrefs seulement, absent sinon (section XREFS).
  words[]         --native-words seulement, absent sinon (section WORDS).
  vtables[]       --native-vtables seulement, absent sinon (section VTABLES).
  labels[]        --native-labels seulement, absent sinon (section LABELS).
  find[]          --native-find seulement, absent sinon (section FIND).
  slices[]        --native-slice seulement, absent sinon (section SLICE).
  async_graph[]   --native-async-graph seulement, absent sinon (section ASYNC_GRAPH).
  fields[]        --native-fields seulement, absent sinon (section FIELDS).
  vcalls[]        --native-vcalls only, absent otherwise (section VCALLS).
  errors          Une entrée de longueur nulle (empty : stored vide ou flux deflate vide)
                  est lue, vide, et n'y figure jamais.
                  Ce qui n'a pas pu être lu : entrée d'archive illisible (on ignore alors
                  si c'était un ELF), DEX illisible, classes sautées, panique du parseur
                  DEX, listing, symex, xrefs, words, vtables, labels, find, slice, async_graph, fields ou vcalls impossible. Une méthode native manquante peut faire
                  apparaître à tort son export en native_unclaimed. Une source illisible
                  est ignorée, les autres sont liées ; si aucune n'a pu être lue,
                  binding est vide et native_methods_declared vaut 0.

ELF (elfs[])
  Est un ELF toute entrée dont les 4 premiers octets décompressés valent 7F 45 4C 46,
  quel que soit son chemin ou son extension. Archive lue par le lecteur ZIP tolérant.
  path            Chemin de l'entrée dans l'APK ; nom du fichier en mode brut.
  split           ELF lu dans un split ABI d'un XAPK : id du split (attribut split de
                  son manifeste). Absent pour le base APK ou un APK simple. Une entrée de
                  split illisible figure dans errors sous la forme <split>!<entry>, un
                  split illisible sous la forme « split <id> : illisible (<raison>) ».
  origin          lib = sous lib/ ; assets = sous assets/ ; res_raw = sous res/raw/ ;
                  other = ailleurs (racine, res/ renommé, META-INF/…) ; raw = fichier ELF
                  passé directement, hors de toute archive, lié comme lib.
  sha256          SHA-256 COMPLET du contenu DÉCOMPRESSÉ, jamais des octets stockés
                  (même sémantique que --extract-libs) : la forme qui se croise avec
                  VirusTotal, MalwareBazaar, Koodous. Jamais tronqué.
  size            Taille décompressée, en octets.
  machine         e_machine : arm, aarch64, x86, x86_64, mips, riscv, unknown(0x..).
  bits / endian   EI_CLASS (32 ou 64 ; 0 si illisible) / EI_DATA (little, big, unknown).
  declared_abi    Répertoire NDK de lib/<abi>/… ; null hors de lib/<abi>/.
  abi_mismatch    machine ou bits incompatibles avec declared_abi.
  elf_type        exec = ET_EXEC, dyn = ET_DYN, rel = ET_REL, other = autre valeur.
  pie             e_type = ET_DYN : chargeable à n'importe quelle base. Vrai pour toute
                  .so et pour un exécutable PIE, faux pour ET_EXEC.
  stripped        Aucune section de type SHT_SYMTAB (.symtab). Sans section headers : vrai.
  interp          Contenu de PT_INTERP (chargeur demandé par un exécutable) ; null sinon.
  sections[]      name ; size = sh_size ; flags : r = SHF_ALLOC (en mémoire, donc lisible),
                  w = SHF_WRITE, x = SHF_EXECINSTR ; entropy = entropie de Shannon du
                  contenu fichier, en bits par octet (0 à 8), 0 pour SHT_NOBITS, arrondie
                  au millième. La section nulle d'index 0 est omise.
  segments[]      type = p_type (LOAD, DYNAMIC, INTERP, NOTE, PHDR, TLS, GNU_EH_FRAME,
                  GNU_STACK, GNU_RELRO, GNU_PROPERTY ; valeur hexadécimale sinon) ;
                  flags = r, w, x de p_flags, - si absent ; vaddr = p_vaddr ; size = p_memsz.
  needed          DT_NEEDED : bibliothèques requises. ?0x.. = nom illisible à cet offset
                  de DT_STRTAB.
  soname          DT_SONAME.
  init            DT_INIT, adresse virtuelle ; null si absent.
  init_array_count
                  DT_INIT_ARRAYSZ / taille de pointeur : constructeurs exécutés au
                  chargement, avant JNI_OnLoad.
  imports         Symboles INDÉFINIS de .dynsym, rangés dans les catégories de la table
                  ci-dessous. other_count = imports hors table : comptés, non listés.
  imports.jni     Exception : JNI_OnLoad et JNI_OnUnload EXPORTÉS (définis).
  exports_count   Symboles définis de .dynsym, de liaison GLOBAL ou WEAK.
  La table dynamique est lue dans PT_DYNAMIC, comme le fait le chargeur. Les symboles
  viennent de .dynsym, trouvée par les section headers : sans eux, imports et exports
  sont vides.

JNI (elfs[].jni)
  jni_onload      JNI_OnLoad est exporté.
  registernatives_string
                  Une région de données en lecture seule contient la chaîne
                  « RegisterNatives ». Indice, pas preuve : l'appel passe par la table de
                  fonctions de JNIEnv et ne laisse aucun symbole.
  jni_registration
                  tables_found = au moins une entrée de table JNINativeMethod reconstruite
                  (registered[] non vide) ; unresolved = JNI_OnLoad exporté mais aucune table
                  reconstruite (noms ou signatures chiffrés, construits à l'exécution, ou
                  relocations d'un format non géré) ; none = ni table ni JNI_OnLoad.
  static_exports[]
                  Exports Java_* démanglés selon les règles JNI : _1 → _, _2 → ;, _3 → [,
                  _0xxxx → unité UTF-16 xxxx, _ seul → /, __ sépare le nom des arguments.
                  symbol = nom exporté ; class = forme Dalvik Lpaquet/Classe; ;
                  method = nom Java ; signature = arguments seuls « (…) », sans type de
                  retour, présente seulement pour un export surchargé (nom long) ; null
                  pour le nom court.
  registered[]    Entrées de tables JNINativeMethod {name, signature, fnPtr} reconstruites
                  dans les régions de données allouées non exécutables, par pas d'un
                  pointeur. Triplet valide : name pointe vers une chaîne C qui est un
                  identifiant Java, signature vers une chaîne C conforme à la grammaire
                  ci-dessous, fnPtr dans un segment LOAD exécutable. Des triplets valides
                  consécutifs forment une même table. Les pointeurs sont lus APRÈS
                  résolution des relocations relatives, base de chargement 0.
                  fn_offset = adresse virtuelle de la fonction ; table_offset = adresse
                  virtuelle de la table ; thumb = bit 0 de fnPtr à 1 sur ARM 32 bits
                  (code Thumb ; bit effacé dans fn_offset). Un name qui commence par
                  SwigDirector_ n'est jamais une entrée (voir swig_director_upcalls).
                  Avec --native-disasm, s'y ajoutent, avant la liaison, les entrées lues à
                  la table passée à RegisterNatives ou à jniRegisterNativeMethods
                  (registered_by_code) qui n'y figurent pas déjà (même name, signature et
                  fn_offset) ; table_offset = adresse passée en argument.
  swig_director_upcalls[]
                  Tables {method, signature} du code généré par SWIG pour ses directors
                  (swig_module_init les passe à GetStaticMethodID) : name commence par
                  SwigDirector_, signature conforme à la grammaire ci-dessous, par pas de
                  deux pointeurs dans les mêmes régions que registered[]. Ce sont des
                  méthodes Java statiques NON natives que le natif appelle (upcalls) : ni
                  liées, ni native_unclaimed. table_offset = adresse virtuelle de la
                  table. Absent si vide.

  Grammaire d'une signature JNI (descripteur complet, chaîne entière) :
    \\((\\[*([ZBCSIJFDV]|L[^;]+;))*\\)\\[*([ZBCSIJFDV]|L[^;]+;)

  Relocations résolues : types R_AARCH64_RELATIVE, R_ARM_RELATIVE, R_X86_64_RELATIVE,
  R_386_RELATIVE, R_RISCV_RELATIVE ; formats RELA (addend explicite), REL (addend lu à
  l'emplacement), RELR (DT_RELR, DT_ANDROID_RELR ; addend lu à l'emplacement). Un
  emplacement non relogé est lu tel quel dans le fichier.

STRINGS (elfs[].strings)
  Chaînes d'au moins 4 caractères des régions de données allouées non exécutables ;
  sans section exploitable, de tous les segments LOAD. Une suite d'octets non UTF-8 est
  redécoupée en segments ASCII. Dédoublonnées. Une chaîne peut tomber dans plusieurs
  catégories. total = nombre de chaînes distinctes de la catégorie ;
  items = les 50 premières, dans l'ordre du fichier.
  paths           Commence par /.
  urls            Contient schéma:// ; schéma = au moins 2 caractères, une lettre en tête,
                  puis lettres, chiffres, + - .
  ips             Contient une IPv4 littérale valide : 4 octets décimaux de 0 à 255. Un
                  numéro de version à quatre composantes y tombe aussi.
  shell           Contient « commande » suivie d'une espace, pour une commande de la table
                  ci-dessous, en début de chaîne ou juste après l'un de : / ; | & ` ( \" '
  java_classes    Nom interne Java, forme L…; acceptée, sous une racine de la table
                  ci-dessous ; caractères A-Z a-z 0-9 _ $ / ; ni // ni / final.
  jni_signatures  Chaîne entièrement conforme à la grammaire des signatures JNI.

LIAISON (binding[]) — seuls les ELF d'origine lib ou raw sont liés
  java            Méthode : Lclasse;->nom(arguments)retour. Pour native_unclaimed : classe
                  et nom de l'export Java_*, arguments seulement s'il est surchargé ; « ? »
                  pour la classe d'une entrée de table, que la table ne porte pas.
  static          Export Java_* de même classe et même nom, et mêmes arguments si l'export
                  est surchargé.
  registered      Entrée de table de même nom ET même signature complète, et une seule
                  méthode native du DEX porte ce couple.
  registered_ambiguous
                  Même cas, mais plusieurs méthodes natives du DEX portent ce couple : la
                  table ne dit pas la classe. candidates = toutes ces méthodes.
  declared_unbound
                  Méthode native du DEX sans export ni entrée de table correspondante dans
                  les ELF de lib/ (bibliothèque chargée d'ailleurs, table non reconstruite,
                  code mort).
  native_unclaimed
                  Export Java_* ou entrée de table d'un ELF de lib/ sans méthode native du
                  DEX correspondante (DEX chiffré ou chargé dynamiquement, bibliothèque
                  tierce, méthode retirée).
  elf / elf_sha256 / fn_offset
                  ELF porteur (chemin, SHA-256 complet) et adresse virtuelle de la fonction ;
                  null pour declared_unbound. Une méthode liée dans plusieurs ELF (une .so
                  par ABI) produit une ligne par ELF.
  candidates      Rempli pour registered_ambiguous seulement.
  disambiguated_by / class
                  Avec --native-disasm, sur une ligne registered_ambiguous seulement :
                  find_class = un RegisterNatives dont la classe vient d'un FindClass de
                  la même fonction enregistre cette fonction ; class = la classe retenue.
                  Le statut ne change pas. Absents sinon.

SUMMARY
  elf_count       Nombre d'ELF inventoriés, toutes origines.
  native_methods_declared
                  Méthodes ACC_NATIVE distinctes, toutes sources de dex_sources fusionnées.
  bound_static, bound_registered, ambiguous, unbound
                  Une méthode compte une fois, sous son meilleur statut :
                  static > registered > registered_ambiguous > declared_unbound.
  unclaimed       Nombre de lignes native_unclaimed.

DÉSASSEMBLAGE (elfs[].disasm) — avec --native-disasm seulement, absent sinon
  Désassemblage statique, sans exécution ni émulation, des fonctions qui portent la
  frontière Java↔natif. AArch64, ARM et Thumb-2 (yaxpeax-arm), x86 et x86_64
  (iced-x86) ; ELF petit-boutiste seulement. --disasm-depth N (défaut 1) ;
  --disasm-max-insns N (défaut 4000) ; --disasm-full ajoute les instructions à la
  sortie texte, le JSON les porte toujours.
  functions[]     Une par adresse ; la première origine trouvée est gardée.
    origin        jni_static = export Java_* ; jni_registered = entrée de table
                  JNINativeMethod ; jni_onload, jni_onunload = JNI_OnLoad, JNI_OnUnload
                  exportés ; init = DT_INIT ; init_array = entrée de DT_INIT_ARRAY, lue à
                  travers les relocations relatives ; entry = e_entry d'un ELF exec ;
                  main = fonction passée à __libc_init (3e argument) ou
                  __libc_start_main (1er argument) par le point d'entrée d'un
                  exécutable, quand cet argument est connu au site d'appel (import par
                  PLT ou GOT) et tombe dans un segment LOAD exécutable ; l'argument peut
                  être lu dans un emplacement de GOT, relogé ou nommant par
                  R_*_GLOB_DAT un symbole défini ; un thunk (saut direct inconditionnel,
                  ou ldr pc sur un littéral, vers une fonction interne : `b main` du
                  crtbegin de bionic ancien) est traversé, 4 sauts au plus ; désassemblée
                  comme un point d'entrée, même avec --disasm-depth 0 ; callee =
                  fonction interne appelée directement par une fonction déjà
                  désassemblée, jusqu'à --disasm-depth niveaux (0 = points d'entrée
                  seuls) ; user_root = racine --native-root ; export = symbole exporté
                  enraciné par --native-roots exports. Une adresse déjà enracinée garde
                  sa première origine : les racines ajoutées ne créent aucun doublon.
    --native-root <SPEC>, répétable
                  SPEC = nom d'un symbole défini (.dynsym ou .symtab), ou adresse
                  hexadécimale 0x… ; en ARM 32 bits le bit 0 de l'adresse donne le mode,
                  et un préfixe t: (Thumb) ou a: (ARM) le force, 0x facultatif après le
                  préfixe (t:4c78). Une SPEC qui ne désigne ni un symbole défini ni une
                  adresse d'un segment exécutable dans AUCUN ELF produit un WARN qui la
                  nomme, jamais une erreur ; une SPEC mal formée est une erreur.
    --native-roots exports
                  Enracine chaque symbole défini STT_FUNC de .dynsym, de liaison GLOBAL
                  ou WEAK, sauf le runtime C/C++ (préfixes de la table RUNTIME EXCLU en
                  fin de légende). Pour le code appelé par un injecteur après dlopen,
                  hors JNI.
    address       Adresse virtuelle de la fonction, bit Thumb effacé.
    Mode (ARM 32 bits)
                  ARM ou Thumb, décidé à l'entrée de la fonction. jni_static, jni_onload,
                  jni_onunload, init, init_array, entry, main, export et user_root (sans
                  préfixe) : bit 0 de st_value ou de la valeur lue (un symbole autre que
                  STT_FUNC compte quand ce bit vaut 1 ; pair, il peut désigner des
                  données) ; jni_registered : bit 0 de fnPtr. callee : mode du
                  branchement, selon les règles de l'ARM ARM (BranchWritePC, ALUWritePC,
                  BXWritePC, LoadWritePC) — b et bl immédiats gardent le mode courant ;
                  blx immédiat bascule ARM <-> Thumb ; bx / blx registre, ldr pc et
                  pop {…, pc} suivent le bit 0 de la cible quand elle est connue ;
                  écriture du pc par une instruction de données (mov pc, Rm ; add pc,
                  Rm ; add pc, Rn, Rm) : en Thumb le mode reste Thumb et le bit 0 est
                  ignoré, en ARM (ARMv7) le bit 0 décide comme pour bx. La cible d'une
                  telle écriture est suivie quand l'évaluateur la connaît, y compris par
                  littéral + add pc + lecture de table. Dans tous les cas, un symbole
                  défini à la cible l'emporte : le bit 0 de son st_value.
    disasm_status ok = tous les chemins atteints ont été parcourus, invalid_paths
                  éventuels compris ; truncated = un plafond a interrompu le parcours,
                  voir truncated_reason ; arch_unsupported = autre machine ou ELF
                  gros-boutiste, aucune instruction ; invalid_entry = adresse hors
                  segment exécutable ou première instruction indécodable.
    truncated, truncated_reason
                  Plafonds seulement : max_insns = --disasm-max-insns atteint ; panic =
                  panique pendant l'analyse de la fonction, rendue vide.
    truncated_at  {address, bytes} : pour max_insns, première instruction non lue ;
                  absent sinon.
    invalid_paths[]
                  Chemins abandonnés, l'exploration continuant avec les autres
                  successeurs : {address, bytes, reason, reached_from}. reason :
                  invalid_instruction = octets indécodables atteints par un chemin ;
                  decoder_panic = le décodeur a paniqué sur l'instruction, traitée comme
                  invalide ; outside_exec = chemin sorti des segments exécutables (bytes
                  vide). reached_from = adresse du dernier branchement qui mène à ce
                  bloc, null si c'est le chemin de l'entrée. Un code aplati (type OLLVM)
                  y laisse ses blocs morts : prédicats opaques menant à des octets
                  poubelle. Les instructions lues avant l'abandon restent listées, avec
                  leurs appels et chaînes. Pendant --native-disasm, un hook de panique
                  muet remplace celui du programme : les paniques rattrapées n'écrivent
                  rien sur stderr ; le hook d'origine est rétabli ensuite.
    instructions[]
                  address, bytes (hexadécimal), mnemonic, operands, triées par adresse.
                  mnemonic coproc = instruction coprocesseur, VFP ou Advanced SIMD (ARM,
                  Thumb-2) que yaxpeax-arm ne décode pas : seule sa longueur est connue,
                  ses écritures éventuelles dans les registres généraux ne sont pas
                  suivies. Instructions media A32 (ARMv6/v7), que yaxpeax-arm 0.5.0
                  refuse en bloc, décodées à la main et nommées : ubfx, sbfx, bfi, bfc,
                  uxtb, uxth, uxtb16, sxtb, sxth, sxtb16, leurs formes à accumulation
                  uxtab, uxtah, uxtab16, sxtab, sxtah, sxtab16, puis rev, rev16, revsh,
                  rbit, usat, ssat, pkhbt, pkhtb, sel, usad8, usada8 ; sans effet de flot,
                  Rd devient inconnu, Rd = pc termine le bloc. Les autres instructions
                  media A32 (addition parallèle, multiplications, udf) restent
                  invalid_instruction. Délimitation par descente récursive depuis
                  l'entrée : seuls les successeurs explicites sont suivis (instruction
                  suivante, cible de branche), jamais la suite d'un retour, d'un saut,
                  d'un tail-call ou d'un appel sans retour. Appel sans retour : appel
                  direct vers un import de la table IMPORTS SANS RETOUR, ou vers une
                  fonction interne déjà désassemblée dont aucun chemin ne revient (rien
                  n'est supposé d'une fonction pas encore vue). st_size borne la fonction
                  quand un symbole le donne, sinon le début d'une autre fonction connue
                  arrête le parcours.
    calls[]       Appels et tail-calls distincts. kind : internal = cible dans l'ELF,
                  symbol = symbole de .dynsym ou .symtab à cette adresse, null sinon ;
                  plt = import appelé par un stub PLT ou par un emplacement de GOT,
                  import = nom résolu par R_*_JUMP_SLOT ou R_*_GLOB_DAT de PT_DYNAMIC,
                  target null si l'appel passe par la GOT ; indirect = cible non résolue,
                  target null ; unresolved = cible directe nulle ou hors des segments LOAD
                  exécutables, target conservée, aucune fonction callee créée. Les appels
                  par la table de JNIEnv y figurent en indirect.
                  Stub PLT reconnu en évaluant ses instructions jusqu'au saut indirect :
                  AArch64 adrp / ldr / br ; ARM add ip, pc / add ip, ip / ldr pc, [ip]!
                  (forme courte à 3 mots ou longue à 4) ou movw / movt / add ip, pc ;
                  x86_64 jmp [rip+…] ; x86 jmp [ebx+…]. Sur ARM, seule une cible en mode
                  ARM peut être une entrée PLT.
                  Veneer d'interworking Thumb-1 → ARM (builds armeabi, ARMv5), 16 octets
                  à la cible d'un appel ou d'un saut direct en Thumb : `bx pc` (4778),
                  `nop` (46c0), puis en ARM `ldr ip, [pc, #0]` (e59fc000), `add pc, ip,
                  pc` (e08cf00f) et un littéral de 32 bits. L'appel est rapporté vers la
                  cible RÉELLE = littéral + adresse de `add pc, ip, pc` + 8, en mode ARM
                  (Thumb si le bit 0 de la cible vaut 1) : plt avec le nom d'import si
                  c'est un stub PLT reconnu, exactement comme un appel direct au PLT ;
                  internal vers cette cible sinon. veneer = adresse du veneer traversé,
                  absent pour tout autre appel. Aucune fonction callee n'est créée pour
                  le veneer, et un import sans retour derrière un veneer termine le
                  chemin comme un appel direct.
    string_refs[] address = instruction qui forme l'adresse ; target = adresse de la
                  chaîne ; value = octets jusqu'au premier nul, 256 au plus ; encoding =
                  utf8, ou hex pour des octets non UTF-8 d'une section en lecture seule.
                  Adresses formées par ADRP+ADD, ADR, LDR littéral, ADD pc, LEA rip ou
                  sur base connue (GOT x86), MOV immédiat x86.
    jni_calls[]   Appels de fonctions de JNIEnv, et de JavaVM pour les wrappers C++.
                  name = fonction de JNINativeInterface, ou de JNIInvokeInterface pour
                  DestroyJavaVM, AttachCurrentThread, DetachCurrentThread, GetEnv,
                  AttachCurrentThreadAsDaemon ; index = sa position dans cette table,
                  emplacements réservés compris (sources en fin de légende).
      form        vtable = appel indirect à un décalage de la table lue au premier
                  argument ; cxx_wrapper = appel direct (plt, internal, ou emplacement
                  de GOT) d'une méthode inline de jni.h émise hors ligne, reconnue à son
                  symbole _ZN7_JNIEnv<n><Nom>E… ou _ZN7_JavaVM<n><Nom>E…. En C++ this
                  est l'env ou la JavaVM : les arguments de jni.h occupent les mêmes
                  registres que sous la forme vtable (FindClass : nom en x1 / r1 ;
                  Get*ID : nom en x2 / r2, signature en x3 / r3 ; RegisterNatives :
                  table en x2 / r2, nombre en x3 / r3) ; jnihelp = appel direct (plt,
                  internal, ou emplacement de GOT) de jniRegisterNativeMethods(env,
                  className, gMethods, numMethods) de libnativehelper JNIHelp, symbole
                  exact ou surcharge C++ _Z24jniRegisterNativeMethods… : rangé sous
                  RegisterNatives (index 215), className est une chaîne C en x1 / r1,
                  table et nombre aux mêmes registres ; le symbole tient lieu de preuve
                  de l'env.
      resolved    true = l'appel est attribué à JNIEnv avec preuve (env suivi, premier
                  argument d'une fonction JNI ou écrit par GetEnv / AttachCurrentThread,
                  ou symbole de wrapper) ET tous les arguments décodés pour cette
                  fonction sont connus ; false sinon, avec unresolved_reason.
      unresolved_reason
                  Présent si resolved = false, première cause dans cet ordre :
                  env_unproven = forme vtable sans env prouvé, qui est aussi la forme
                  d'un appel virtuel C++ ; class_unresolved = nom de classe de FindClass
                  inconnu, ou jclass de Get*ID / RegisterNatives qui ne vient pas d'un
                  FindClass suivi, ou className de jniRegisterNativeMethods inconnu ;
                  name_unresolved, signature_unresolved = chaîne de
                  Get*ID inconnue ; table_unresolved = aucune entrée JNINativeMethod lue
                  pour RegisterNatives.
      class, method, signature
                  Chaînes passées en argument dans la même fonction pour FindClass,
                  Get[Static]MethodID, Get[Static]FieldID, RegisterNatives,
                  jniRegisterNativeMethods (class en forme L…;) ; absents sinon. Valeurs
                  suivies jusqu'au site d'appel à travers adrp+add, adr, ldr littéral,
                  mov / orr registre, add #imm, movw / movt, ldr [pc, #imm] + add pc,
                  ldr / str [rn, rm] et [pc, rm] sans décalage ni réécriture (ARM, GOT
                  indexée du code PIC), et la pile (str / stur puis ldr / ldur à la même
                  adresse sp ou fp + décalage).
    syscalls[]    svc, swi, syscall, sysenter, int 0x80 ; number = valeur de x8, r7, rax
                  ou eax si elle est connue à cet endroit, null sinon.
  upcalls[]       {class, name, signature} des Get[Static]MethodID / Get[Static]FieldID
                  dont la classe vient d'un FindClass suivi.
  registered_by_code[]
                  {class, name, signature} des entrées JNINativeMethod passées à
                  RegisterNatives quand la classe vient d'un FindClass de la même fonction,
                  ou à jniRegisterNativeMethods quand className est connu (voir
                  disambiguated_by). Reversées dans jni.registered avant la liaison.
  imports_called  Imports appelés par les fonctions désassemblées, par catégorie de la
                  table des imports ; other = hors table.
  invalid_paths_count
                  Somme des invalid_paths des fonctions de l'ELF.
  Suivi de valeurs : registres oubliés à chaque cible de branche, sauf sp et les
  registres callee-saved écrits une seule fois dans la fonction ; mémoire suivie pour
  la pile et les adresses connues ; rien ne passe d'une fonction à l'autre, sauf l'env
  ou la JavaVM en premier argument d'un callee.
  Invisible : chaînes construites ou déchiffrées à l'exécution, code natif absent de
  l'APK, cibles des tables de sauts ; les instructions des blocs IT (Thumb) sont lues
  comme inconditionnelles.

INDEX DES CHAÎNES (elfs[].string_index) — --native-string-index, avec --native-disasm
  Balayage LINÉAIRE des sections exécutables (sans section headers : des segments
  LOAD exécutables), instruction après instruction, sans suivre aucun branchement : il
  atteint les fonctions jamais désassemblées, appelées seulement par pointeur (handler
  de hook, callback). Il relève les formations d'adresse que reconnaît string_refs —
  ARM et Thumb : ldr littéral puis add pc ; AArch64 : adrp puis add ou ldr ; x86_64 :
  lea [rip+…] — vers une section allouée en lecture seule (sans section headers : un
  segment LOAD non inscriptible). L'évaluateur repart d'un état vide après chaque
  retour ou saut, à chaque début de fonction connu, et après un octet indécodable.
  ⚠️ HEURISTIQUE : un pool de littéraux, une table de sauts ou des données au milieu
  du code sont décodés comme des instructions et peuvent produire des références
  fausses, ou masquer des vraies. Une entrée se vérifie au listing (--native-listing).
  string_index_mode
                  ARM 32 bits seulement : mode du balayage. mapping_symbols = symboles
                  de mapping $a (ARM), $t (Thumb), $d (données, sautées) de .symtab ;
                  function_modes = sans eux, mode du symbole de fonction connu le plus
                  proche en amont (bit 0 de st_value), Thumb avant le premier ;
                  default_thumb = aucun indice, tout est lu en Thumb (ARMv7). Absent
                  pour les autres machines.
  value, target, encoding
                  Chaîne (256 octets au plus, jusqu'au premier nul), son adresse
                  virtuelle, et utf8 ou hex comme dans string_refs.
  refs[]          Une par instruction qui forme l'adresse : address = instruction ;
                  function = début de la fonction qui la contient ; function_source :
                    symbol   symbole de fonction défini le plus proche en amont qui la
                             couvre (dans st_size ; st_size nul : pas de prologue entre
                             le symbole et la référence) ;
                    disasm   fonction désassemblée dont les instructions encadrent la
                             référence, si son début est plus proche ;
                    prologue sinon, le dernier push {…, lr} ou stp x29, x30 vu par le
                             balayage avant la référence.
                  function et function_source valent null quand rien de tout cela
                  n'existe.

ANOMALIES (elfs[].anomalies, code avant « : », détail après)
  abi_mismatch    ELF incompatible avec son répertoire lib/<abi>/.
  elf_outside_lib ELF hors de lib/ : l'installateur ne l'extrait pas, c'est le code de
                  l'application qui le charge ou l'exécute (packer, dropper). Jamais
                  pour origin raw.
  section_headers_absent
                  Pas de section headers. Le chargeur s'en passe, les outils non.
  section_headers_invalid
                  Table des section headers illisible (taille d'entrée, offset, e_shstrndx).
  section_headers_incoherent
                  Section qui déborde du fichier, ou .dynsym illisible.
  dynamic_unreadable
                  PT_DYNAMIC hors du fichier.
  entry_outside_exec
                  e_entry non nul hors de tout segment LOAD exécutable.
  section_wx      Section à la fois SHF_WRITE et SHF_EXECINSTR.
  segment_wx      Segment LOAD à la fois PF_W et PF_X.
  high_entropy_exec
                  Section exécutable d'entropie supérieure à 7.2 bits par octet : code
                  chiffré ou compressé possible (packing).
  relocation_unsupported
                  Relocations présentes mais non décodées : DT_ANDROID_REL / DT_ANDROID_RELA
                  ou sections SHT_ANDROID_REL / SHT_ANDROID_RELA (format packé APS2), ou
                  type RELATIVE non modélisé pour la machine. Les tables JNI qui en
                  dépendent ne sont pas reconstruites.
  relocation_unreadable
                  Table de relocations hors segment chargé ou hors du fichier.
  jni_export_malformed
                  Export Java_* que les règles de démanglage JNI ne décodent pas.
  elf_unreadable  En-tête ou program headers illisibles (raison donnée). L'ELF reste
                  inventorié (chemin, origine, sha256, taille, architecture si l'en-tête
                  la donne) ; les autres champs gardent leur valeur par défaut (false, 0,
                  vide, null).
  disasm_failed   Panique pendant --native-disasm : disasm est vide pour cet ELF.
  opaque_dead_code
                  Informative, --native-disasm : au moins 3 fonctions abandonnent un
                  chemin sur les mêmes octets (détail : octets et nombre de fonctions).
                  Un motif répété désigne des octets poubelle derrière des prédicats
                  opaques plutôt que du code, signe d'obfuscation par aplatissement.
                  Les fonctions invalid_entry ne comptent pas : leur seul chemin abandonné
                  est leur point d'entrée (racine erronée), pas un bloc mort.

LISTING (listings[]) — --native-listing <spec>, répétable, avec --native-disasm
  spec            <elf>@<adresse> ou <elf>@<début>-<fin> : <elf> = elfs[].path exact, ou
                  * pour tous les ELF ; adresses virtuelles hexadécimales, 0x facultatif ;
                  fin EXCLUE. Sur ARM 32 bits, le bit 0 de l'adresse à 1 = Thumb ; il est
                  effacé de début et fin.
  Une adresse seule liste toute la fonction désassemblée qui commence à cette adresse,
  ou à défaut qui passe par elle ; aucune = erreur. Une plage liste les instructions,
  dans la plage, de la fonction désassemblée qui passe par son début ; à défaut, elle
  est décodée linéairement de début à fin, sans suivre aucun branchement, dans le
  mode (ARM ou Thumb) du début, au plus --disasm-max-insns instructions ; un octet
  indécodable y devient (invalid) et le décodage reprend juste après. Les octets sont
  relus dans l'APK ou le fichier ELF analysé.
  elf             elfs[].path de l'ELF listé.
  start, end      Bornes listées : celles de la fonction (end = fin de sa dernière
                  instruction), ou celles de la plage.
  instructions[]  address, bytes, mnemonic, operands comme dans disasm ; comment =
                  ce que le désassemblage a attribué à cette adresse, séparé par des
                  virgules : chaîne référencée (entre guillemets), import ou symbole
                  appelé, sinon kind et cible de l'appel (internal, unresolved,
                  indirect), puis nom de la fonction JNIEnv ou JavaVM appelée ; null si
                  rien. Un indirect résolu en appel JNI ne garde que le nom JNI.

SYMEX (symex[]) — --native-symex <elf|*>@<début>, répétable, avec --native-symex-watch
  Une entrée par fonction et par ELF analysé. Indépendant de --native-disasm ; AArch64 seulement.
  symex             Propagation de valeurs symboliques dans une fonction, chemin par chemin, sans solveur ni exécution : d'où vient la valeur lue ou écrite par une instruction.
  watch             Instruction observée (--native-symex-watch, adresses hexadécimales séparées par des virgules), relevée à chaque passage d'un chemin.
  chemin            Suite d'instructions depuis entry ; b.cond, cbz, cbnz, tbz, tbnz et les cibles d'une table de saut ouvrent des chemins frères, sans aucun test de faisabilité ; csel, csinc, csinv, csneg et leurs alias n'en ouvrent pas (voir ite). Dans la fonction analysée, tous, sauf ceux arrêtés en off_target ; dans les appelés suivis, plafonnés par callee_forks.
  ordre d'exploration Le chemin courant continue après un branchement, le frère attend. Les frères ouverts dans la fonction analysée passent tous avant ceux ouverts dans des appelés. Parmi les premiers : avec directed vrai, celui dont le point de reprise a la plus petite distance aux watches, le plus récent à égalité ; avec directed faux, du plus récent au plus ancien. Parmi les seconds, du plus récent au plus ancien. max_paths compte les deux groupes.
  directed          Vrai : exploration dirigée vers les watches. Avant d'explorer, graphe de flot de la fonction analysée dans sa plage (bound), par désassemblage linéaire, sans exécution : blocs ; arêtes des branchements directs ; cibles d'un br reconnues comme table de saut (même lecture que table de saut, état pris au début du bloc du br), ou, à défaut, table dont la base est posée hors du bloc : adr xB ; ldrb wE, [xT, xI] ou ldrh wE, [xT, xI, lsl #1] ; add xB, xB, xE, lsl #2 ; br xB, quand dans la plage xT n'est écrit que par une paire adrp + add ou par un seul adr (un bl ou un blr n'écrit que x0..x18), entrées non signées d'1 ou 2 octets, n + 1 entrées pour le cmp wI (ou xI), #n et le b.hi qui précèdent juste le bloc ; sans ce cmp et ce b.hi, plus de 64 entrées ou une cible hors de la plage, br non résolu ; arête de retour après chaque bl et blr. Distance d'un bloc = nombre minimal de blocs jusqu'à un bloc qui contient un watch, par parcours arrière ; infinie sans chemin vers un watch ; un br non résolu est supposé pouvoir mener à un watch (distance finie, la plus grande). Sert à l'ordre d'exploration et au statut off_target, jamais dans un appelé. Faux avec --native-symex-undirected, avec bound = none, ou dès qu'un watch est hors de la plage de la fonction analysée : ni élagage ni ordre par distance pour toute l'analyse.
  drapeaux          NZCV opaques : cmp, tst, ccmp ne sont jamais évalués ; c'est pourquoi les deux issues d'un branchement sont explorées et les deux valeurs d'une sélection gardées (ite).
  elf               elfs[].path de l'ELF analysé ; avec *, chaque ELF AArch64 dont un segment LOAD exécutable contient l'adresse demandée.
  fn_start          Début de la plage qui borne la fonction (symbol ou eh_frame), même quand l'adresse demandée tombe au milieu ; l'adresse demandée elle-même si bound vaut none. L'état initial est pris à entry.
  fn_end            Fin, exclue, de la plage qui borne la fonction, en hexadécimal ; null si bound vaut none.
  bound             Origine de la plage : symbol = st_size non nul du symbole qui commence à l'adresse demandée ; eh_frame = FDE de .eh_frame qui contient l'adresse demandée (il peut commencer avant) ; none = ni l'un ni l'autre, et toute adresse exécutable qui n'est pas le début d'une autre fonction connue est dans la fonction (borne lâche sur un ELF strippé). Même règle pour chaque fonction entrée par bl ou par appel terminal, d'après sa première instruction.
  entry             Adresse de départ, avec l'état initial : l'adresse demandée, ou --native-symex-entry (une seule --native-symex), dans la fonction.
  budgets           Par exploration : depth = profondeur des appels suivis, morceaux et ensemble follow exclus (--native-symex-depth, défaut 0, max 4) ; max_insns = instructions par chemin (défaut 20000) ; max_paths = chemins par exploration (défaut 256) ; fragment_max = taille maximale d'un morceau ; callee_forks = frères par appel suivi. Et refine = relances au plus (--native-symex-refine, défaut 4 ; 0 : aucun raffinement).
  callee_forks      Nombre de chemins frères qu'un appel suivi depuis la fonction analysée peut ouvrir, tous niveaux d'imbrication confondus, de l'entrée dans cet appelé à son retour (--native-symex-callee-forks, défaut 2 ; 0 : aucun). Le compteur suit le chemin, un frère hérite de celui de son parent, et il revient à zéro dans la fonction analysée. Quota atteint : un branchement conditionnel continue en séquence, une table de saut ne garde que sa première cible.
  forks_dropped     Nombre de branchements d'appelés non ouverts à cause de callee_forks (une cible de table de saut écartée compte pour un), dans la dernière exploration.
  fragment_max      Taille maximale d'un morceau, en octets (--native-symex-fragment-max, défaut 64) ; 0 : aucun morceau, toute fonction suivie compte dans la profondeur.
  follow            Ensemble à suivre : adresses de bl, ou de b hors de la fonction courante, suivis quelle que soit la profondeur et à tout niveau. Donné par --native-symex-follow (adresses hexadécimales séparées par des virgules), puis complété par le raffinement.
  raffinement       Quand un watch relève sur un chemin une adresse, une valeur ou une cible qui contient, même imbriqué, un load(n, A), chaque appel direct sauté plus tôt sur ce chemin (bl, ou b hors de la fonction courante, vers du code exécutable, ni import ni copie, non suivi) dont l'un des arguments x0..x8 au moment de l'appel n'est pas une constante, a la même base que A et un décalage constant inférieur ou égal à celui de A, est désigné. Les appels désignés hors de follow y sont ajoutés et la fonction est réexplorée depuis entry. Au plus refine relances ; arrêt dès qu'une exploration n'ajoute aucun appel. Désigner un appel ne prouve pas qu'il écrit en A.
  rounds[]          Une entrée par exploration complète de la fonction : round = 0 pour la première, puis un par relance ; follow = adresses des appels de l'ensemble follow pendant cette exploration ; paths = chemins explorés. Tous les autres champs de symex[] (paths_explored, paths_cut, compteurs, watches, calls, indirect_branches) sont ceux de la dernière exploration.
  couverture        Celle d'un appelé suivi est partielle (callee_forks, abandon sur boucle coupée). Avec depth = 0 (défaut), les seuls appelés parcourus sont les morceaux et ceux de follow : désignés par le raffinement ou par --native-symex-follow.
  paths_explored    Chemins menés à leur fin, quel que soit leur statut.
  paths_cut         Nombre de chemins par statut de fin autre que returned.
  budget_hit        Un chemin s'est arrêté sur max_insns, ou des chemins ont été abandonnés faute de max_paths : la couverture est partielle.
  returned          Statut : ret de la fonction analysée ; fin normale, absente de paths_cut.
  cut_loop          Statut : le chemin arrive une troisième fois à la même adresse dans le même contexte d'appel (boucle coupée), dans la fonction analysée elle-même (aucun bl suivi en cours). Dans un appelé, la même coupure abandonne l'appelé (abandoned) et le chemin continue.
  callees_abandoned Nombre de chemins qui ont abandonné au moins un appelé.
  callees_incomplete Nombre de chemins qui ont dépilé au moins un cadre incomplet : appelé suivi par bl dont un appel direct interne (bl, ou b hors de sa plage) n'a pas été suivi, profondeur atteinte et hors de follow. Un import, un appel indirect ou une copie modélisée ne rendent pas un cadre incomplet ; un morceau ne l'est jamais, l'appel non suivi marque alors la fonction suivie qui l'englobe.
  indirect_branch   Statut : br, dans la fonction analysée elle-même (aucun appel suivi en cours), vers une cible qui n'est ni une adresse connue ni une table de saut reconnue ; cible dans indirect_branches. Dans une fonction appelée, ce br est un indirect_tail.
  budget            Statut : max_insns atteint sur ce chemin.
  noreturn          Statut : appel non suivi d'un import sans retour (liste IMPORTS SANS RETOUR).
  trap              Statut : brk, hlt ou udf.
  invalid           Statut : octets indécodables, ou adresse hors segment LOAD exécutable.
  off_target        Statut, avec directed vrai seulement : le chemin entre, dans la fonction analysée elle-même (aucun appel suivi en cours), dans un bloc de distance infinie, d'où aucun watch n'est atteignable. Un chemin qui a passé son dernier watch finit souvent ainsi ; ce qu'il a relevé compte.
  const             Forme : constante, écrite en hexadécimal (0x112).
  init(r)           Forme : valeur du registre r à entry, x0..x30 ou sp ; q0..q31 pour un registre vectoriel de 128 bits.
  global(a)         Forme : adresse virtuelle a formée par adrp+add, adr ou une constante ; global(a) + 0x10 se replie en global(a+0x10).
  load(n, a)        Forme : n octets lus en a, jamais écrits sur le chemin et non repliés (voir repli) ; contenu inconnu, étendu par des zéros.
  repli             Une lecture jamais écrite sur le chemin, à une adresse absolue (constante ou global), est remplacée par sa valeur dans deux cas seulement : octets présents dans le fichier d'un segment PT_LOAD sans PF_W (constantes) ; lecture de 8 octets alignée, entière, dans PT_GNU_RELRO, sur un emplacement de relocation relative connu (global(valeur relogée)). Restent des load : .data, .bss, octets hors fichier, emplacement RELRO d'un import, lecture RELRO partielle ou non alignée, toute adresse relative à un registre. La valeur repliée a pour origine l'instruction de lecture.
  a + b, a - 0xN    Forme add : somme normalisée en base + décalage, termes triés, constantes repliées en un décalage final.
  sub(a, b)         Forme : différence qui ne se replie pas en décalage constant.
  and, or, xor      Formes : opérations bit à bit, constantes repliées ; and(e, 0xff), and(e, 0xffff), and(e, 0xffffffff) s'écrivent zext.
  lsl, lsr, asr     Formes : décalage à gauche, logique à droite, arithmétique à droite.
  mul               Forme : produit modulo 2^64 (madd, msub, mul, smaddl, umaddl).
  zextN(e)          Forme : N bits de poids faible de e (N = 8, 16 ou 32) étendus par des zéros ; écriture d'un registre w, uxtb, uxth.
  sextN(e)          Forme : N bits de poids faible de e étendus par le bit de signe ; ldrsb, ldrsh, ldrsw, sxtb, sxth, sxtw.
  truncN(e)         Forme : N bits de poids faible de e ; valeur rangée sur N bits, ou octets extraits d'une valeur plus large.
  ite(c, a, b)      Forme : a si la condition c est vraie, b sinon ; écrite par csel, csinc, csinv, csneg et leurs alias (cset, csetm, cinc, cinv, cneg), qui n'ouvrent pas de chemin. c = code de condition @ adresse de l'instruction de sélection (eq@0x1a2c) : condition opaque, jamais évaluée ni rapprochée d'une autre. ite(c, a, a) s'écrit a ; condition al ou nv : a ; une opération sur un ite n'est pas distribuée dans ses branches. Sa trace réunit celles de a et de b.
  unknown(r, i, s)  Forme : valeur inconnue, de raison r, née à l'instruction i, dans le registre s, ou au décalage s (+0x…) depuis le début de la zone perdue.
  call_not_followed Raison : x0..x18, q0..q7, q16..q31 et moitié haute de q8..q15 après un appel non suivi (import, cible hors code exécutable, profondeur atteinte), un memcpy modélisé ou un appelé abandonné.
  indirect_call     Raison : les mêmes registres après un blr, jamais suivi, ou un indirect_tail.
  unsupported_insn  Raison : registre, ou zone mémoire, écrit par une instruction non modélisée ; registre de statut de stxr.
  budget            Raison : expression de plus de 256 nœuds, ou zone destination d'un memcpy de plus de 4096 octets.
  havoc             Raison : zone destination d'un memcpy/memmove de longueur non constante, de son adresse à la fin de sa base.
  bases             Adresse = base + décalage constant. Deux accès qui se chevauchent sur la même base sont découpés par octets ; deux bases différentes sont SUPPOSÉES NE PAS SE RECOUVRIR (hypothèse jamais vérifiée : init(x0) et init(x1) peuvent désigner la même mémoire).
  mémoire           Vide à l'entrée ; conservée à travers un appel non suivi (hypothèse : l'appelé n'écrit rien que l'appelant relise) ; ce qu'un appelé suivi a écrit reste, même s'il est quitté sans parcourir sa fin.
  registres préservés Hypothèse AAPCS64 : un appelé pris en entier rend sp et x19..x29 intacts. Appliquée quand un appelé suivi par bl est quitté sans que sa fin soit parcourue (appel terminal non suivi, direct ou indirect_tail, ou abandon), et quand le ret d'un cadre incomplet est parcouru (voir callees_incomplete) : sp et x19..x29 reprennent leur valeur à l'entrée du bl, traces comprises. Non appliquée quand le ret d'un appelé complet est parcouru : les valeurs calculées sont gardées, un morceau externalisé appelé par bl pouvant modifier ces registres à dessein.
  appel suivi       bl vers un segment exécutable, si la profondeur le permet ou si l'adresse du bl est dans follow : l'appelé est parcouru avec l'état courant jusqu'à son ret ; un b hors de la plage de la fonction courante est un appel terminal, suivi aux mêmes conditions (adresse du b) et compté dans la profondeur jusqu'au ret. Un morceau est suivi dans tous les cas, sans compter dans la profondeur.
  morceau           Appelé (par bl ou par b terminal) dont la cible commence une plage connue (bound symbol ou eh_frame) d'au plus fragment_max octets : fragment externalisé par le compilateur (prologue, épilogue, ajustement de sp). Toujours suivi, hors profondeur (ni cadres comptés, ni appels terminaux) ; entré par bl, il a son cadre pour le ret, jamais incomplet. Au plus 8 morceaux imbriqués : au-delà, appel ordinaire. Imports et memcpy restent reconnus avant.
  table de saut     br vers global(B) + (entrée << k), l'entrée (1, 2 ou 4 octets, signée ou non) lue dans une table global(T) + index : entrées relues dans l'ELF, un chemin par cible distincte, arrêt à la première cible hors de la plage de la fonction (bound), 64 entrées au plus ; avec bound = none, la lecture peut déborder sur une table voisine. Index constant : une seule entrée lue, une seule cible (souvent déjà repliée en global, voir repli).
  watches[]         insn_addr ; instruction = texte désassemblé ; reached = false si aucun chemin n'y passe ; results[] = résultats distincts entre chemins.
  kind              De results[] : load, store, call (bl, blr), branch (br), def (registre écrit par une autre instruction), other (rien de relevé).
  address           Adresse lue ou écrite ; pour ldp/stp, celle du premier registre.
  value, value2     Valeur lue ou écrite ; value2 = second registre de ldp/stp ; pour def, valeur du registre écrit.
  target, args      Cible de bl, blr ou br, et x0..x3 avant l'instruction.
  sp                De results[] : expression de sp juste avant l'instruction, texte et arbre ; deux résultats qui ne diffèrent que par sp restent distincts. En fin de ligne (sp = …) dans la sortie texte.
  paths             Nombre de chemins qui ont produit ce résultat, ou rencontré cet appel.
  trace             Instructions qui ont produit ou déplacé la valeur (calcul d'adresse exclu), dans l'ordre d'exécution, relevées sur le premier chemin du résultat ; les 256 dernières.
  trace_truncated   Présent et vrai si trace a été tronquée.
  peeks             De results[], avec --native-symex-peek <watch>:<registre>+<décalage>:<longueur> (éléments séparés par des virgules ; watch parmi --native-symex-watch ; registre x0..x30 ou sp ; décalage décimal ou 0x hexadécimal, signe - accepté ; longueur de 1 à 64 octets) : une entrée par lecture demandée pour ce watch, dans l'ordre de l'option. reg, offset, len tels que demandés ; address = valeur du registre juste avant l'instruction, plus le décalage ; bytes = len octets aux adresses croissantes, chacun lu comme le lirait un ldrb à cet endroit (octet extrait d'une écriture plus large, copie modélisée, repli ; un octet jamais écrit donne load(1, …) ; un emplacement RELRO, lu par octets, n'est jamais replié). Ni l'état, ni les chemins, ni les budgets, ni le raffinement n'en dépendent. Deux résultats qui ne diffèrent que par peeks restent distincts. Absent sans lecture demandée pour ce watch. Sortie texte : peek [address] = octets, sous le résultat.
  calls[]           Appels non suivis et copies modélisées : insn_addr, kind, target, import (nom de l'import, s'il y en a un), args = x0..x8 au moment de l'appel (texte seul ; deux entrées qui ne diffèrent que par args restent distinctes), paths.
  indirect          kind de calls[] : blr, jamais suivi.
  direct            kind de calls[] : bl, ou b hors de la fonction, non suivi.
  indirect_tail     kind de calls[] : br non résolu dans une fonction appelée (un cadre d'appel empilé, ou un appel terminal suivi) : appel terminal indirect, registres perdus comme pour un blr (indirect_call), puis retour à l'appelant.
  abandoned         kind de calls[] : appelé abandonné sur une boucle coupée ; insn_addr = bl du dernier appel suivi, target = sa cible. Le cadre est dépilé (appels terminaux compris), x0..x18 et les registres vectoriels sont perdus (call_not_followed), sp et x19..x29 restaurés (registres préservés), et le chemin reprend après le bl.
  copy              kind de calls[] : memcpy, memmove, __memcpy_chk ou __memmove_chk, reconnu par PLT, symbole ou emplacement de GOT (blr), y compris au bout de b ; x2 constante = copie octet par octet de [x1] vers [x0], x0 = destination.
  indirect_branches[] br non résolus : insn_addr, target, paths.
  text, expr        Chaque expression est donnée deux fois : texte stable, et arbre JSON ({\"load\": {\"size\": 1, \"addr\": …}}, {\"add\": [a, b]}, {\"ite\": {\"cond\", \"then\", \"else\"}}, {\"unknown\": {\"reason\", \"insn\", \"slot\"}}).

XREFS (xrefs[]) — --native-xrefs <elf|*>@<adresse>[,<adresse>...], répétable
  Une entrée par ELF et par adresse cible : la fonction qui la contient, les instructions qui y branchent, les instructions et les données qui en portent l'adresse. Rien n'est exécuté ; AArch64 seulement ; indépendant de --native-disasm. Une seule passe sur le code de l'ELF pour toutes les adresses d'une --native-xrefs.
  adresses          Hexadécimales, préfixe 0x facultatif, séparées par des virgules, de 1 à 64 par --native-xrefs ; doublons retirés. Un élément mal formé est cité dans l'erreur.
  elf               elfs[].path de l'ELF. Avec *, chaque ELF AArch64 dont une section allouée contient la cible (sans section headers : un segment LOAD), les autres ELF ignorés ; une cible qu'aucun ne contient est dans errors. Nommé explicitement : toutes les cibles, même hors de toute section ; un ELF non AArch64 est une erreur.
  target            Adresse cherchée.
  section           Nom de la section allouée qui contient la cible ; null s'il n'y en a pas.
  function          Fonction qui contient la cible, par le même code que SYMEX : fn_start, fn_end, bound (symbol, eh_frame ou none) ; avec none, fn_start est l'adresse elle-même et fn_end est null. Absent si la cible n'est pas dans un segment LOAD exécutable.
  code_refs         Branchements directs des sections exécutables dont la destination est exactement la cible : bl, b, b.cond, bc.cond, cbz, cbnz, tbz, tbnz, chaque mot aligné sur 4 octets étant décodé. insn_addr ; mnemonic ; kind ; function = celle qui contient l'instruction, même règle.
  call              kind de code_refs : bl.
  jump              kind de code_refs : b.
  cond_jump         kind de code_refs : b.cond, bc.cond, cbz, cbnz, tbz, tbnz.
  addr_refs         Instructions des sections exécutables qui forment ou accèdent exactement à l'adresse de la cible, par le balayage des xrefs de --native-strings : adr ; adrp puis add immédiat 64 bits qui lit le registre de l'adrp (sa destination peut être un autre registre) ; adrp puis ldr ou str à décalage immédiat non signé, toutes largeurs et registres vectoriels compris, prfm exclu, sur le registre de l'adrp ; ldr littéral. Appariement : au plus 8 instructions de l'adrp à l'instruction qui s'en sert ; tout est oublié au début de chaque zone exécutable et de chaque fonction connue (symbole ou FDE), après b, br et ret ; x0..x18 et x30 après bl et blr ; une instruction qui réécrit le registre de l'adrp entre les deux défait la paire ; sp n'est jamais suivi. insn_addr = instruction qui achève l'adresse ; adrp_addr = l'adrp, absent pour adr et ldr littéral ; kind ; function.
  address           kind de addr_refs : l'instruction met l'adresse de la cible dans un registre (adr ; adrp puis add ; ldr littéral 64 bits dont le mot lu, relogé s'il y a lieu, vaut la cible).
  load              kind de addr_refs : lecture à l'adresse de la cible (adrp puis ldr ; ldr littéral, toutes largeurs, dont l'adresse lue est la cible).
  store             kind de addr_refs : écriture à l'adresse de la cible (adrp puis str).
  data_refs         Mots de 8 octets alignés sur 8 des sections allouées non exécutables présentes dans le fichier (RELRO, .got, .data compris ; sans section headers : segments LOAD non exécutables) qui valent la cible. vaddr ; section (null sans section headers) ; relocated = vrai si la valeur après relocation relative (R_AARCH64_RELATIVE en REL ou RELA, RELR) vaut la cible, faux si seul le mot du fichier la vaut.
  métadonnées       Exclues de data_refs, qui ne lit que les données du programme : les sections de type REL, RELA, RELR (et leurs variantes Android), DYNSYM, STRTAB, HASH, GNU_HASH, GNU_versym, GNU_verdef, GNU_verneed et DYNAMIC, et les sections nommées .eh_frame et .eh_frame_hdr ; et, avec ou sans section headers, tout mot dont l'offset de fichier tombe dans une table de relocations déclarée par PT_DYNAMIC (DT_RELA, DT_REL, DT_RELR, DT_ANDROID_RELR, DT_JMPREL). Sans section headers, .dynsym, .dynstr, les tables de hachage et .eh_frame ne sont pas reconnues et restent lues.
  total, truncated, items Chaque liste est triée par adresse croissante puis coupée à --native-xrefs-max (défaut 2000, par liste et par cible) ; total compte toutes les références trouvées ; truncated vaut vrai si items en garde moins que total.
  limites           Une absence de référence n'est pas une preuve : branchement indirect (br, blr), adresse calculée, adrp et son add, ldr ou str éloignés ou séparés par une fin de fonction, table de sauts, code chiffré ou généré à l'exécution échappent à la recherche. code_refs ne compte que les branchements dont la destination est exactement la cible, pas ceux qui visent l'intérieur de la fonction. data_refs ne voit que les mots alignés sur 8 ; les relocations autres que relatives (R_AARCH64_ABS64 vers un symbole, formats packés APS2) ne sont pas appliquées. function ne lit le st_size que d'un symbole qui commence exactement à l'adresse : l'intérieur d'une fonction connue seulement par son symbole, sans FDE, donne bound = none.
  Sortie texte : une ligne par entrée (elf, cible, section, fonction), puis chaque liste avec son total, (tronqué) si truncated, et une ligne par référence.

WORDS (words[]) — --native-words <elf|*>@<adresse>:<nombre>[,<adresse>:<nombre>...], répétable
  Mots de 8 octets lus à partir d'une adresse, relocations relatives appliquées, et ce que chacun désigne. Rien n'est exécuté ; AArch64 seulement ; indépendant de --native-disasm. Aucune interprétation au-delà de kind : ni longueur de chaîne Rust devinée, ni type de table.
  plages            Adresse hexadécimale, préfixe 0x facultatif, alignée sur 8 ; nombre de mots décimal, de 1 à 512 ; de 1 à 64 plages par --native-words, séparées par des virgules, dans l'ordre donné, doublons gardés. Un élément mal formé est cité dans l'erreur.
  elf               elfs[].path de l'ELF. Avec *, chaque ELF AArch64 dont une section allouée contient le début de la plage (sans section headers : un segment LOAD), les autres ELF ignorés ; une plage qu'aucun ne contient est dans errors. Nommé explicitement : toutes les plages, même hors de toute section ; un ELF non AArch64 est une erreur.
  start, count      Début de la plage et nombre de mots, tels que demandés. Une plage n'est jamais refusée parce qu'elle déborde de sa section : chaque mot est jugé seul.
  items[]           Un mot par élément, dans l'ordre des adresses : index (rang depuis 0) ; offset = 8 × index, en hexadécimal depuis start ; vaddr ; section = section allouée qui contient le mot, null s'il n'y en a pas ou sans section headers.
  raw               Valeur du mot lue dans le fichier, petit-boutiste. Absent si le mot n'a pas d'octets dans le fichier : section sans contenu (SHT_NOBITS, .bss), hors de toute section allouée, ou, sans section headers, hors de la partie fichier des segments LOAD.
  value             Valeur après relocation relative (R_AARCH64_RELATIVE en REL ou RELA, RELR, base de chargement 0) si le mot en porte une, sinon raw. Absent quand raw l'est.
  relocated         Vrai si une relocation relative porte sur le mot ; value est alors l'addend, pas le contenu du fichier.
  kind              code, data, int ou none. Un mot non relogé d'une bibliothèque partagée ou d'un exécutable indépendant de la position (ET_DYN) est toujours un entier : int, quelle que soit sa valeur ; seul un mot relogé y est code ou data. Dans un ET_EXEC, d'après value seulement.
  code              kind : value est dans une section allouée exécutable (sans section headers : un segment LOAD exécutable). function = fonction qui contient value, par le même code que SYMEX et XREFS : fn_start, fn_end, bound (symbol, eh_frame ou none). at_start = vrai si value est exactement le début d'une fonction : début de la plage d'un symbole ou d'un FDE, ou adresse d'un symbole de fonction défini ; avec bound = none et sans symbole, faux.
  data              kind : value est dans une section allouée non exécutable qui n'est pas une section de métadonnées de l'édition de liens (même règle que les métadonnées de data_refs, section XREFS ; sans section headers : un segment LOAD non exécutable, aucune exclusion). target_section = nom de cette section, absent sans section headers. text = au plus 96 octets du fichier à value, coupés au premier octet nul, quand c'est du texte UTF-8 non vide sans caractère de contrôle autre que tabulation et fin de ligne ; text_truncated = vrai si ni ces 96 octets ni l'octet suivant ne sont nuls. Absents sinon (section sans contenu comprise).
  int               kind : mot non relogé d'un ET_DYN ; sinon toute autre valeur, y compris une valeur qui tombe dans une section de métadonnées de l'édition de liens, et zéro si aucune section ne contient l'adresse 0.
  none              kind : le mot n'a pas de raw ; value absent.
  vtable_like       Par plage : vrai quand les trois premiers mots ont la forme d'un en-tête de table de méthodes Rust (destructeur, taille, alignement) : mot 0 de kind code avec at_start vrai, ou de value nulle ; mot 1 de kind int, inférieur à 0x100000 ; mot 2 de kind int, puissance de deux, au plus 4096. size et align = values des mots 1 et 2, en hexadécimal, présents seulement si vtable_like est vrai. C'est un indice, pas une preuve : trois mots quelconques peuvent avoir cette forme, et, dans un ET_EXEC, une taille qui tombe dans une section de code ou de données (sans section headers : dans un segment LOAD) est classée code ou data et fait manquer une vraie table.
  limites           Seules les relocations relatives sont appliquées : un mot relogé par R_AARCH64_ABS64 vers un symbole, ou par un format packé APS2, garde sa valeur du fichier. Dans un ET_EXEC, kind ne regarde que l'adresse : un entier qui tombe dans une section de code ou de données y est classé code ou data.
  Sortie texte : une ligne par plage (elf, début, nombre de mots, vtable_like avec size et align), puis une ligne par mot : offset, vaddr, section, raw, value (relogé), kind et ses champs.

VTABLES (vtables[]) — --native-vtables <elf|*>
  Tables de méthodes Rust (destructeur, taille, alignement, méthodes) recensées dans un ELF AArch64, reconnues à leur forme. Rien n'est exécuté ; indépendant de --native-disasm. Chaque mot est classé par le code de WORDS (relocation relative, kind, at_start), sans autre définition.
  zones parcourues  Sections allouées non exécutables présentes dans le fichier, en lecture seule, ou inscriptibles mais entièrement couvertes par PT_GNU_RELRO (non inscriptibles après relocation : .data.rel.ro, .got) ; les sections de métadonnées de l'édition de liens (règle de data_refs, section XREFS) sont exclues. Sans section headers : segments LOAD ni inscriptibles ni exécutables, et segments PT_GNU_RELRO. Mots de 8 octets alignés sur 8, une table ne débordant jamais de sa zone.
  détection         Une adresse T est le début d'une table quand : le mot T+0x0 est relogé et pointe exactement sur le début d'une fonction (kind code, at_start vrai), ou vaut zéro sans relocation ; le mot T+0x8 n'est pas relogé et vaut au plus 0x1000000 ; le mot T+0x10 n'est pas relogé, est une puissance de deux, au plus 4096 ; le mot T+0x18 est relogé et pointe exactement sur le début d'une fonction. Début d'une fonction : symbole ou FDE de .eh_frame, comme XREFS.
  méthodes          Mots consécutifs à partir de T+0x18, relogés et pointant exactement sur le début d'une fonction ; la table s'arrête au premier mot qui ne l'est pas ou au début d'une autre table détectée, selon ce qui vient en premier. Une table dont la première méthode est le début d'une autre table n'a aucune méthode et n'est pas rendue.
  elf               elfs[].path de l'ELF ; une entrée par ELF retenu. Avec *, chaque ELF AArch64, les autres ignorés ; aucun ELF AArch64 est une erreur. Nommé explicitement : un ELF non AArch64 est une erreur.
  tables_total      Tables détectées dans l'ELF, avant filtres.
  tables_matched    Tables qui passent tous les filtres.
  truncated         Vrai si tables en rend moins que tables_matched (--native-vtables-max).
  tables[]          Triées par adresse croissante, coupées à --native-vtables-max (défaut 500). vaddr = T ; section = zone qui la contient (null sans section headers) ; drop = adresse du destructeur, null si le mot T+0x0 vaut zéro ; size, align = mots T+0x8 et T+0x10 ; methods_count ; methods[] = offset depuis T (0x18, 0x20…), value = adresse de la méthode, function = fn_start, fn_end, bound comme XREFS.
  matched           Avec --native-vtables-fn seulement : décalages depuis T où une adresse demandée figure, 0x0 pour le destructeur.
  addr_refs, data_refs Avec --native-vtables-refs seulement : instructions qui forment exactement l'adresse T et mots de données qui la valent, par le code et selon les règles de XREFS (addr_refs, data_refs, métadonnées), en une seule passe sur le code pour toutes les tables rendues ; total et truncated, plafond 2000 par liste et par table (défaut de --native-xrefs-max, que cette option ne règle pas).
  --native-vtables-fn Adresses hexadécimales, préfixe 0x facultatif, séparées par des virgules, de 1 à 64, doublons retirés : ne garder que les tables dont le destructeur ou une méthode vaut l'une d'elles.
  --native-vtables-slot Décalage, 0x hexadécimal ou décimal, multiple de 8, au moins 0x18 : ne garder que les tables qui ont une méthode à ce décalage.
  --native-vtables-size Nombre, 0x hexadécimal ou décimal : ne garder que les tables dont size le vaut.
  --native-vtables-at Adresses hexadécimales comme --native-vtables-fn : ne garder que les tables qui commencent à l'une d'elles.
  --native-vtables-max Plafond du nombre de tables rendues par ELF, défaut 500 ; tables_total et tables_matched restent exacts.
  --native-vtables-refs Cherche addr_refs et data_refs des tables rendues ; sans elle, aucune recherche de références.
  filtres           Optionnels, combinés par ET. Un élément mal formé est cité dans l'erreur.
  limites           La détection structurelle ne prouve rien : un bloc de données qui a par hasard cette forme est rendu comme une table, et une table sans méthode n'est pas détectée. La fin d'une table n'est pas marquée dans le binaire : deux tables collées dont la seconde n'a pas de destructeur valide peuvent être fusionnées, et un pointeur de fonction étranger placé juste après la dernière méthode peut être compté en trop. Une fonction présente dans une table n'est pas la preuve qu'un appel indirect donné la vise : le mode rend des candidats. Une absence de référence à une table n'est pas une preuve : adresse calculée, ADRP et ADD éloignés. Seules les relocations relatives sont lues : un ELF ET_EXEC sans relocation relative, ou une table relogée par R_AARCH64_ABS64 ou par un format packé APS2, n'est pas détectée.
  Sortie texte : une ligne par ELF (tables_total, tables_matched, tronqué), puis une ligne par table (adresse, section, destructeur, taille, alignement, nombre de méthodes, décalages trouvés), les méthodes indentées avec leur décalage et leur fonction, puis les références s'il y en a.

LABELS (labels[]) — --native-labels <elf|*>
  Pour chaque fonction d'un ELF AArch64, les chaînes qu'elle référence et une étiquette de lecture tirée d'elles : l'index inverse des xrefs de --native-strings, par fonction au lieu de par chaîne. Rien n'est exécuté ; indépendant de --native-disasm. Exemple : --native --native-labels='lib/arm64-v8a/libapp.so' --native-labels-match=connect.
  chaînes           Celles de --native-strings --xrefs sur l'ELF, sans motif et au --min-length par défaut (4) : même extraction, mêmes boundary (nul, rust_fatptr, rust_code, heuristic), mêmes références (adrp_add, adr, ldr_literal, fatptr, et fatptr_array depuis un tableau de morceaux de format propagé, d'au plus max_propagated_array couples). Chaque instruction de ces références est rattachée à la fonction bornée qui la contient.
  fonction bornée   Règle de fn_start de --native-strings (functions) : symbole STT_FUNC défini de .symtab ou .dynsym (fin = début + st_size ; st_size nul : pas de fin, la fonction court jusqu'au début suivant), sinon FDE de .eh_frame. Une instruction qu'aucune fonction bornée ne contient n'est rattachée à rien.
  fragment          Fonction bornée à fin connue d'au plus 64 octets (fn_end - fn_start). Ses chaînes lui restent rattachées, et chacune l'est aussi à chaque fonction bornée qui contient un bl ou un b dont la destination est exactement le début du fragment (call et jump de code_refs, section XREFS, une seule passe sur le code), le fragment lui-même excepté. Seules les chaînes directes du fragment passent ainsi, sans transitivité.
  partagée          Chaîne rattachée par un fragment qu'appellent plus de --native-labels-fragment-fanout fonctions bornées distinctes (défaut 8) : code commun (panique, formatage, runtime async) qui ne décrit aucun de ses appelants. Elle n'entre ni dans names, ni dans all_tags, ni dans label, ni dans module, ni dans --native-labels-match ; elle reste dans strings[], après toutes les chaînes non partagées. Les chaînes directes du fragment lui-même ne sont jamais partagées.
  elf               elfs[].path de l'ELF ; une entrée par ELF retenu. Avec *, chaque ELF AArch64, les autres ignorés ; aucun ELF AArch64 est une erreur. Nommé explicitement : un ELF non AArch64 est une erreur.
  functions_total   Fonctions bornées auxquelles au moins une chaîne non partagée est rattachée, avant filtres.
  functions_shared_only Fonctions bornées dont toutes les chaînes sont partagées ; hors de functions_total, rendues seulement avec --native-labels-fn.
  functions_matched Fonctions qui passent tous les filtres.
  truncated         Vrai si functions en rend moins que functions_matched (--native-labels-max).
  functions[]       Triées par fn_start croissant, coupées à --native-labels-max (défaut 2000).
  fn_start, fn_end, bound Bornes de la fonction ; fn_end null sans fin connue ; bound = symtab ou eh_frame, comme functions de --native-strings.
  crochets          Contenus entre crochets d'une chaîne : groupes qui se suivent sans séparateur en tête de chaîne (« [Messenger][E2EE] y » en donne deux) ; pour chacun, les « [ » consécutifs sont sautés (« [[LogUtil] x » donne LogUtil), le contenu va jusqu'au premier « ] », qui doit tomber dans les 80 premiers caractères de la chaîne ; un contenu vide ou qui contient encore « [ » est ignoré.
  identifiant       Lettre ASCII ou « _ », puis lettres ASCII, chiffres ou « _ », au moins 3 caractères.
  names             Noms de fonction tirés des chaînes non partagées, dans l'ordre des adresses d'instruction, doublons retirés : l'identifiant qui suit « ] » et une espace en tête de chaîne (« ] should_create_e2ee_channel for ») ; un contenu entre crochets qui est lui-même un identifiant commençant par une minuscule et contenant au moins un « _ » (« [internal_find_user_profile] … »).
  all_tags          Contenus entre crochets des chaînes non partagées, dans l'ordre des adresses d'instruction, doublons retirés.
  module            Premier élément de all_tags qui n'est pas dans names ; absent s'il n'y en a pas.
  label             Étiquette de la fonction, null avec none. Tirée des chaînes non partagées, rendues ou non.
  label_kind        Règle qui a donné label, dans cet ordre de priorité : fn_name, log_tag, source_path, none.
  fn_name           label_kind : label = premier élément de names.
  log_tag           label_kind : sans nom, label = premier élément de all_tags.
  source_path       label_kind : sans nom ni tag, label = la première chaîne non partagée qui se termine par « .rs », entière.
  none              label_kind : aucune des trois ; label null.
  strings_total     Rattachements de la fonction, un par triplet (instruction, chaîne, fragment), via_fragment et chaînes partagées compris.
  strings_shared    Rattachements partagés, comptés dans strings_total.
  strings_truncated Vrai si strings en rend moins que strings_total (--native-labels-strings-max).
  strings[]         Les non partagées, triées par insn_addr croissante, puis par vaddr, le rattachement direct avant via_fragment ; puis les partagées, dans le même ordre ; coupées à --native-labels-strings-max (défaut 50), donc d'abord sur les non partagées. vaddr = adresse de la chaîne ; value = son texte, coupé à 200 caractères ; value_truncated = vrai s'il l'a été ; boundary comme --native-strings ; insn_addr = instruction qui achève l'adresse, comme les xrefs de --native-strings, dans le fragment pour un rattachement via_fragment.
  via_fragment      Début du fragment par lequel la chaîne est rattachée ; absent pour un rattachement direct.
  shared            Vrai pour une chaîne partagée, faux sinon.
  fragment_callers  Chaîne partagée seulement : nombre de fonctions bornées distinctes qui appellent son fragment.
  --native-labels-fn Adresses hexadécimales, préfixe 0x facultatif, séparées par des virgules, de 1 à 64, doublons retirés : ne garder que les fonctions bornées qui contiennent l'une d'elles, y compris celles dont toutes les chaînes sont partagées.
  --native-labels-match Motifs non vides, séparés par des virgules : ne garder que les fonctions dont une chaîne non partagée, rendue ou non, via_fragment comprise, contient l'un d'eux, casse ignorée.
  --native-labels-max Plafond du nombre de fonctions rendues par ELF, défaut 2000 ; functions_total, functions_shared_only et functions_matched restent exacts.
  --native-labels-strings-max Plafond des chaînes rendues par fonction, défaut 50, appliqué d'abord aux non partagées ; strings_total, strings_shared, names, all_tags, module et label restent calculés sur toutes.
  --native-labels-fragment-fanout Nombre de fonctions appelantes au-delà duquel les chaînes d'un fragment sont partagées, défaut 8.
  filtres           Optionnels, combinés par ET. Un élément mal formé est cité dans l'erreur.
  adresses          Chaînes hexadécimales préfixées 0x.
  limites           Une fonction sans chaîne référencée n'apparaît pas. Les limites des références de chaînes s'appliquent : une adresse calculée, un ADRP et son ADD éloignés échappent au balayage, et la chaîne n'est alors rattachée à aucune fonction. Une chaîne rattachée par fragment appartient à l'un des appelants du fragment, pas forcément à tous : via_fragment le signale. Un appel au fragment par branchement indirect (br, blr), conditionnel ou vers son intérieur n'est pas vu, et n'entre pas dans fragment_callers. Le seuil de partage est un paramètre de l'outil, pas une mesure. L'étiquette est une aide de lecture, pas un nom de fonction prouvé : un nom de names est celui qu'écrit un message de journal.
  Sortie texte : une ligne par ELF (functions_total, functions_shared_only, functions_matched, tronqué), puis une ligne par fonction (bornes, bound, label_kind et label, module, names, tags, nombre de chaînes dont partagées), et une ligne par chaîne : insn_addr, vaddr, boundary, value, « via » suivi du fragment s'il y a lieu, et « partagée » avec fragment_callers.

FIND (find[]) — --native-find <elf|*>
  Dans tout le code d'un ELF AArch64, les instructions qui accèdent à un champ de structure par son décalage depuis un registre de base, ou qui forment l'adresse de ce champ ; sert à trouver les fonctions qui copient un champ d'une structure vers une autre. Rien n'est exécuté ; indépendant de --native-disasm. Exemples : « qui lit l'octet +0x16a » : --native --native-find='lib/arm64-v8a/libapp.so' --native-find-off=0x16a --native-find-access=load --native-find-size=1 ; « quelles fonctions lisent +0x16a et écrivent +0x1bc » : --native --native-find='*' --native-find-off=0x16a,0x1bc --native-find-access=load,store, puis garder dans functions[] celles dont counts porte loads non nul pour 0x16a et stores non nul pour 0x1bc.
  parcours          Celui des xrefs de --native-strings et de --native-xrefs : chaque mot de 4 octets aligné des sections exécutables, une seule passe pour tous les décalages. Une instruction que le décodeur refuse n'est pas rendue.
  load              Chargement dont l'opérande mémoire est [base, #décalage] à décalage immédiat, registre entier ou SIMD : ldr, ldrb, ldrh, ldrsb, ldrsh, ldrsw (décalage non signé mis à l'échelle), ldur et variantes (immédiat signé de 9 bits), ldtr et variantes, forme pré-indexée [base, #décalage]!, forme post-indexée ; ldp, ldnp, ldpsw.
  store             Rangement de même forme : str, strb, strh, stur et variantes, sttr et variantes, formes pré et post-indexées ; stp, stnp.
  post-indexé       [base], #n : l'accès se fait à base + 0, puis base avance de n ; le décalage de l'accès est 0.
  addr              add xN, xM, #décalage, ou sub xN, xM, #décalage pour un décalage négatif : registres 64 bits, sans drapeaux (ni adds, ni subs, ni cmp, ni cmn), immédiat éventuellement décalé de 12 bits. mov xN, sp (add #0) est un addr de décalage 0.
  emplacement       Accès d'une instruction à un décalage. ldp, stp et leurs variantes en ont deux : décalage et décalage + largeur d'un registre ; chacun est comparé aux décalages demandés, et une instruction dont les deux correspondent donne deux éléments de matches.
  elf               elfs[].path ; une entrée par ELF retenu. Avec *, chaque ELF AArch64, les autres ignorés ; aucun ELF AArch64 est une erreur. Nommé explicitement : un ELF non AArch64 est une erreur.
  fonction bornée   Règle de LABELS : symbole STT_FUNC défini de .symtab ou .dynsym, sinon FDE de .eh_frame.
  matches_total     Emplacements qui passent tous les filtres, avant --native-find-max.
  functions_total   Fonctions bornées qui contiennent au moins l'un de ces emplacements.
  truncated         Vrai si matches en rend moins que matches_total (--native-find-max).
  functions[]       Triées par fn_start croissant, jamais coupées par --native-find-max. fn_start, fn_end, bound comme LABELS.
  counts[]          Un élément par décalage demandé qui a au moins un emplacement dans la fonction, dans l'ordre de --native-find-off : offset ; loads, stores, addrs = nombre d'emplacements load, store et addr à ce décalage.
  matches[]         Triées par insn_addr croissante, puis par offset ; coupées à --native-find-max (défaut 2000).
  insn_addr         Adresse de l'instruction.
  mnemonic, operands Texte de l'instruction, tel que l'écrit le décodeur de LISTING.
  access            load, store ou addr.
  size              Largeur de l'emplacement en octets : 1, 2, 4, 8 ou 16 ; pour ldp et stp, celle d'un registre ; absent pour addr.
  base              Registre de base : x0 à x30, ou sp.
  offset            Décalage de l'emplacement depuis base, donc l'un des décalages demandés : 0x hexadécimal, précédé de « - » s'il est négatif.
  function          Fonction bornée qui contient l'instruction : fn_start, fn_end, bound comme LABELS ; null hors de toute fonction bornée.
  --native-find-off Obligatoire. Décalages hexadécimaux, préfixe 0x facultatif, signe - admis, séparés par des virgules, de 1 à 16, doublons retirés. Un négatif s'écrit avec « = » : --native-find-off=-0x8.
  --native-find-access Sous-ensemble de load, store, addr, séparés par des virgules ; défaut les trois.
  --native-find-size Largeurs en octets parmi 1, 2, 4, 8, 16, séparées par des virgules ; défaut toutes ; sans effet sur addr.
  --native-find-base any (tout registre de base), sp (pointeur de pile seulement) ou nosp (tout sauf le pointeur de pile) ; défaut nosp. Le pointeur de cadre x29 n'est pas sp : nosp garde les accès qui passent par lui.
  --native-find-in  Adresses hexadécimales, préfixe 0x facultatif, séparées par des virgules, de 1 à 64, doublons retirés : ne garder que les fonctions bornées qui contiennent l'une d'elles ; une instruction hors de toute fonction bornée est alors écartée.
  --native-find-max Plafond du nombre de matches rendus par ELF, défaut 2000 ; matches_total, functions_total et functions[] restent exacts.
  filtres           Combinés par ET ; matches_total, functions_total et counts comptent après filtres. Un élément mal formé est cité dans l'erreur.
  adresses          Chaînes hexadécimales préfixées 0x.
  limites           Un décalage identifie un champ seulement dans une structure donnée : le même décalage sert à d'autres structures, le résultat est une liste de candidats. Un accès fait par un pointeur calculé d'abord (add puis chargement à décalage nul) apparaît comme addr, pas comme load ni store. Un accès fait dans un fragment externalisé est rendu dans le fragment, pas dans ses appelants. Un accès à décalage dans un registre ([base, xN]), ou par memcpy, échappe au mode. Les limites du parcours du code s'appliquent : seules les sections exécutables que décrivent les section headers sont lues, un ELF sans section headers ne donne rien, et un mot de données placé dans le code est lu comme une instruction.
  Sortie texte : une ligne par ELF (matches_total, functions_total, tronqué), une ligne par fonction (bornes, bound, puis pour chaque décalage offset:loads/stores/addrs), puis une ligne par match : insn_addr, access, size (« - » pour addr), base, offset, mnemonic et operands, fonction ou « hors fonction ».
SLICE (slices[]) — --native-slice <elf|*>@<fonction> --native-slice-at=<adresse>:<emplacement>[,...]
  D'où vient une valeur : depuis un registre ou une zone mémoire lus juste avant une instruction, remontée du graphe de flot d'une fonction AArch64 sur tous ses chemins à la fois, sans les énumérer : à chaque point, l'ensemble des emplacements encore recherchés ; chaque instruction remontée les transforme ; jonction = union ; boucle = point fixe. Rien n'est exécuté ; indépendant de --native-disasm et de --native-symex. Exemple : « d'où vient l'octet lu en 0x2f3c0 à x0+0x5a9 » : --native --native-slice='lib/arm64-v8a/libapp.so@0x2f000' --native-slice-at=0x2f3c0:x0+0x5a9:1.
  elf               elfs[].path ; une entrée par ELF retenu. Avec *, chaque ELF AArch64 dont un segment LOAD exécutable contient la fonction.
  fn_start, fn_end, bound Plage de la fonction, comme SYMEX : bound = symbol (st_size non nul du symbole qui commence à l'adresse demandée) ou eh_frame (FDE qui contient l'adresse demandée, il peut commencer avant). Une fonction sans l'un ni l'autre est une erreur.
  graphe de flot    Celui de SYMEX (désassemblage linéaire de la plage, cibles des tables de saut lues comme SYMEX, y compris une table dont la base est posée hors du bloc du br : voir directed), par instruction : b.cond, cbz, cbnz, tbz, tbnz mènent à leurs deux issues ; ret, et b ou b.cond hors de la plage, sont les sorties.
  jump tables       Resolved jump tables are followed: their targets are ordinary successors of the br. A br left unresolved by that reading is read again from the start of its block, each register whose base value there is an address of a LOAD segment standing for that address, by the same table reader as SYMEX; base values are then recomputed to a fixed point and the next br tried again. A br still unresolved keeps reason indirect_branch.
  valeur de base    Avant chaque instruction, chaque registre x0..x30 et sp vaut une base plus un décalage constant, calculés vers l'avant jusqu'au point fixe : le registre à l'entrée de la fonction, une adresse absolue (constante ou adresse formée), la valeur écrite par une instruction, ou la valeur d'une jonction où deux chemins en apportent deux différentes. Le code sans prédécesseur connu ne contribue pas aux jonctions ; chacune de ses instructions a ses propres valeurs de jonction. add et sub d'une constante gardent la base et ajustent le décalage ; un appel écrit x0..x18 et x30, sauf un fragment sans appel ni br qui ne sort que par ret : seulement les registres que ses instructions écrivent, et x30.
  emplacement       Registre (x0..x30, sp ; q0..q31 suivis en interne et rendus dans les sources) ou zone mémoire : base + décalage sur n octets. Une zone est rattachée à la base du registre qui la désigne : une addition de constante au registre ajuste le décalage. Deux bases différentes sont supposées disjointes, comme dans SYMEX, sauf un registre relu depuis un emplacement de pile où la fonction a rangé un registre : il peut valoir la valeur rangée (voir alias).
  base              Dans location : x0..x30 ou sp = valeur du registre à l'entrée de la fonction qui contient insn_addr ; sans base = adresse absolue ; <registre>@<adresse> = valeur écrite dans ce registre par l'instruction à cette adresse ; <registre>@join:<adresse> = valeur de ce registre à la jonction qui commence à cette adresse.
  location          Emplacement rendu : registre (x8) ; partie d'un registre, [premier octet:longueur] (x2[6:2]) ; zone, <base>+<décalage>:<longueur> (x0+0x5a9:1, sp-0x30:8), ou <adresse>:<longueur> pour une adresse absolue.
  règles            Sémantique de chaque instruction : celle de SYMEX, appliquée à l'instruction seule. Copie et calcul entre registres : l'emplacement devient chacun des registres opérandes. Chargement : le registre devient la zone lue ; ses octets au-delà de la largeur lue viennent de l'extension (const 0, ou dernier octet lu pour une extension de signe). Rangement : la partie de la zone recherchée que l'écriture recouvre devient le registre rangé, le reste continue de remonter. Constante ou adresse formée : source const ou global. Instruction qui n'écrit pas l'emplacement : traversée.
  appels            memcpy, memmove, __memcpy_chk, __memmove_chk (reconnus comme dans SYMEX) : la partie de la zone couverte par la destination x0 sur x2 octets devient la partie correspondante de la source x1 ; x0 après l'appel devient x0 avant ; x2 non constant : source call, et la zone continue aussi de remonter. Pour un memcpy atteint dans un fragment ou une appelée suivie, x0, x1 ou x2 dont la valeur vient d'un registre à l'entrée de cette fonction est lu chez l'appelant juste avant l'appel, d'appelant en appelant : une longueur posée par l'appelant est donc constante. Fragment externalisé (fonction de 64 octets au plus appelée par bl ou b) : toujours traversé, quelle que soit la profondeur ; il voit tous les registres et la mémoire de l'appelant. Autre appel direct : si l'emplacement est un registre non préservé par AAPCS64 (x0..x18, x30, registres vectoriels) ou une zone dont la base est dans x0..x8 au moment de l'appel, l'appel est suivi dans la limite de --native-slice-depth ou de --native-slice-follow : la recherche reprend depuis chaque sortie de l'appelée et revient dans l'appelante juste avant l'appel ; sinon source call. Registres préservés (x19..x29, sp), zones dont la base n'est pas transmise et zones absolues traversent l'appel. Appel indirect (blr) : mêmes conditions, source indirect_call. Un import PLT n'est jamais suivi.
  alias             Égalité supposée possible, jamais certaine, entre un registre relu de la pile et un registre qui y a été rangé. Emplacement de pile : 8 octets dont l'adresse a pour base sp à l'entrée de la fonction, quel que soit le registre qui la désigne (sp, x29 ou autre registre dérivé de sp par addition de constante). Rangement : instruction de la fonction qui écrit sur les 8 octets d'un emplacement de pile les octets 0..7 d'un même registre x0..x30, dans l'ordre ; un stp en fait deux. Relecture : instruction de la fonction qui écrit les 8 octets d'un registre x0..x30 depuis les 8 octets d'un emplacement de pile ; un ldp en fait deux. Valeurs possibles d'une relecture : définitions atteignantes, calculées sur le graphe de flot de la fonction jusqu'au point fixe, par emplacement : pour chaque rangement au même emplacement, au même décalage, qui atteint le point juste avant la relecture par au moins un chemin, la valeur du registre rangé juste avant le rangement. Un rangement de 8 octets dans l'emplacement tue les précédents et crée le sien ; toute autre écriture de la fonction dont l'adresse a pour base sp à l'entrée et qui recouvre au moins un octet de l'emplacement (rangement partiel, registre vectoriel, octets venant de plusieurs registres, constante, emplacement de 8 octets décalé, zone perdue de fin connue) les tue sans en créer ; un appel (bl, blr), une écriture par une autre base, une zone perdue sans fin connue ne tuent rien. Jonction = union ; le code non atteint depuis l'entrée ne transmet rien. Une valeur elle-même écrite par une relecture est remplacée par les valeurs possibles de celle-ci, décalage ajouté, sur 4 niveaux au plus, puis gardée telle quelle. Une valeur absolue n'est gardée que si c'est une adresse d'un segment LOAD de l'ELF : un entier rangé puis relu n'est pas un pointeur. Au plus 2 relectures supposées par chemin : un pas qui en ajouterait une troisième (ou une valeur qui en porte à elle seule plus de 2) n'est pas franchi et donne une source unknown de reason alias_depth. Usage, toujours en plus de la règle exacte, qui reste appliquée : une écriture dont l'adresse peut valoir la zone recherchée donne les sources ou emplacements de ses octets, et la zone continue aussi de remonter inchangée ; de même pour la destination x0 d'un memcpy ; un appel atteint seulement par un registre qui peut valoir la base de la zone est suivi ou donne sa source call ou indirect_call, et la zone continue aussi de remonter dans l'appelante avant l'appel ; une zone dont la base est écrite par une relecture est aussi cherchée, juste avant la relecture, à partir de chaque valeur possible. Un appel atteint par la base exacte se comporte comme sans alias ; s'il est suivi, la zone vue par un registre relu y est cherchée en plus. Le retour d'une appelée vers l'appelante passe par la valeur exacte des registres. Aucune source n'est retirée par un alias.
  state hop         With --native-slice-state only. The memory a declared register points to at the entry of the analysed function is the state of a task, kept from one call of the function (a poll) to the next. When the search reaches the entry of the analysed function with a zone whose base is a declared register (x1+0x88:8), the init_mem source stays (the value may have been set before the first call), and the zone is also searched from just after each write that covers at least one of its bytes, whatever the path: a write of the function itself (store, or lost zone) whose address has that entry register as base, or a write of an outsourced fragment it calls by bl or b whose address base holds that entry register plus a constant at the call. Only the covered bytes are searched from the write; the others stay init_mem. At most 2 hops per path; a third one is not taken and gives an unknown source of reason state_depth. Searches with and without hops share --native-slice-max-steps; complete stays false if the budget cut.
  queries[]         Une entrée par requête, dans l'ordre de --native-slice-at.
  state             Registers declared by --native-slice-state, in order; empty array without the option.
  sources_state     With --native-slice-state only, absent otherwise: number of sources, counted on sources_total, that carry state_stores.
  at                Adresse de l'instruction de la requête ; l'emplacement est lu juste avant elle.
  complete          Faux si le budget --native-slice-max-steps ou le plafond --native-slice-max-sources a été atteint : résultat partiel.
  steps             Itérations du point fixe : couples (point, emplacement) traités.
  sources_total     Sources distinctes trouvées, exact au-delà de --native-slice-max-sources.
  sources_truncated Vrai si sources en rend moins que sources_total.
  sources[]         Triées par insn_addr, puis kind, puis bytes ; coupées à --native-slice-max-sources (défaut 200). Une source par (kind, location ou value, insn_addr, call_target, reason, bytes, aliases, state_stores) ; jonction = union.
  kind              arg, init_mem, const, global, call, indirect_call ou unknown.
  arg               kind : registre à l'entrée de la fonction analysée ; location ; insn_addr = fn_start.
  init_mem          kind : zone mémoire à l'entrée de la fonction analysée, jamais écrite en remontant ; location ; insn_addr = fn_start.
  const             kind : constante écrite par l'instruction insn_addr (mov, movz, movn, movk, ldr littéral lu dans l'ELF, octets d'une extension par zéros) ; value.
  global            kind : adresse formée par l'instruction insn_addr (adr, adrp, add sur une page) ; value.
  call              kind : appel en insn_addr, non suivi, qui peut écrire location (emplacement juste après l'appel) ; call_target.
  indirect_call     kind : appel indirect en insn_addr qui peut écrire location ; call_target = expression de la cible si connue.
  unknown           kind : remontée coupée en insn_addr sur ce chemin ; location ; reason.
  indirect_branch   reason : instruction sans prédécesseur connu dans une fonction qui contient un br non résolu ; ou sortie par un br non résolu d'une fonction suivie (appelée ou fragment) : une source par br, insn_addr = le br, location = l'emplacement recherché à cette sortie, les autres sorties remontées comme d'habitude.
  no_predecessor    reason : instruction sans prédécesseur connu dans une fonction sans br non résolu (atteinte seulement depuis l'extérieur, ou jamais) ; ou fonction suivie sans sortie ni br non résolu : insn_addr = son début.
  computed_address  reason : adresse lue calculée à partir de plusieurs registres ([xN, xM]), ou zone dont la base n'existe pas à l'entrée d'une appelée.
  unmodeled         reason : instruction illisible, ou que la sémantique de SYMEX ne modélise pas (registre écrit inconnu, zone écrite perdue).
  alias_depth       reason : pas par alias non franchi, parce qu'il porterait à plus de 2 les relectures supposées sur le chemin (voir alias) ; insn_addr = l'instruction où le pas aurait été franchi, location = l'emplacement recherché, aliases = les relectures déjà supposées. Le même emplacement continue de remonter sans ce pas.
  state_depth       reason: state hop not taken because it would bring the hops on the path above 2 (see state hop); insn_addr = fn_start, location = the zone searched at the entry, state_stores = the writes already taken. The init_mem source of the same zone is still rendered.
  value             const et global : valeur, hexadécimal 0x.
  insn_addr         Instruction de la définition ; fn_start pour arg et init_mem ; l'appel pour call et indirect_call.
  call_target       call : adresse de l'appelé ; indirect_call : expression de la cible, base et décalage du registre comme dans base, [e] = valeur de 8 octets lue à l'adresse e, trois niveaux au plus ; absent sinon.
  reason            unknown seulement.
  bytes             [début, fin) : octets de l'emplacement demandé que la source couvre ; un registre demandé en a 8, petit-boutiste.
  chain[]           Chaîne de définitions témoin, la première trouvée (parcours en largeur) : instructions qui ont transformé l'emplacement, de la source vers la requête, celle de la source exclue ; insn_addr, mnemonic, operands comme LISTING ; au plus 64.
  chain_truncated   Vrai si chain a été coupée à 64.
  aliases           Adresses des relectures dont l'égalité avec un rangement a été supposée sur le chemin de la source (voir alias), hexadécimal 0x, triées, sans doublon ; absent si aucune. La source se lit alors « si le registre relu vaut bien ce qui avait été rangé ». chain contient la relecture à l'endroit où l'alias est franchi. Deux sources qui ne diffèrent que par aliases sont rendues toutes deux.
  state_stores      Addresses of the writes a state hop restarted from on the path of the source (see state hop), hexadecimal 0x, sorted, without duplicates; absent if none. The source holds only if an earlier call of the function executed these writes. chain contains each write. Two sources that differ only by state_stores are both rendered.
  --native-slice-at Obligatoire. <adresse>:<emplacement>, séparés par des virgules, de 1 à 16, doublons retirés ; adresse hexadécimale, préfixe 0x facultatif, dans la plage de la fonction et alignée sur 4 ; emplacement = registre (x0..x30, sp) ou <registre>+<décalage>:<longueur> (décalage décimal ou 0x, signe + ou -, longueur de 1 à 64), lu avec la valeur du registre juste avant l'instruction : 0x2f3c0:x8, 0x2f3c0:x0+0x5a9:1, 0x2f3c0:sp+0x1c61:1.
  --native-slice-depth Niveaux de fonctions appelées suivies, défaut 1, maximum 4 ; un fragment n'en consomme pas.
  --native-slice-follow Adresses hexadécimales de bl (ou de b) suivis quelle que soit la profondeur, séparées par des virgules.
  --native-slice-max-steps Budget d'itérations du point fixe par requête, défaut 200000.
  --native-slice-max-sources Plafond de sources rendues par requête, défaut 200 ; sources_total reste exact.
  --native-slice-state Registers x0..x7, 1 to 4, comma separated, duplicates removed: the memory each one points to at the entry of the analysed function persists from one call to the next (see state hop). No effect without --native-slice.
  erreurs           Requête mal formée : refus de la ligne de commande qui cite l'élément. Adresse hors de la fonction, fonction sans fin connue : entrée de errors qui cite l'élément.
  limites           Tous les chemins du graphe de flot sont couverts, y compris impossibles : des sources en trop, jamais en moins dans la limite du modèle et du budget ; complete dit si le budget a coupé. Bases mémoire différentes supposées disjointes : une écriture par un pointeur calculé autrement n'est pas vue, sauf par un registre relu de la pile (alias). Alias : seuls les emplacements de pile de la fonction sont suivis (base sp à l'entrée) ; un pointeur rangé dans une structure du tas ou dans l'état d'une tâche ne l'est pas ; un rangement fait dans un fragment externalisé ou dans une fonction appelée n'entre pas dans les valeurs possibles ; un rangement de moins de 8 octets, ou reconstitué par morceaux, non plus ; l'alias est une possibilité : une source qui porte aliases dit « si le registre relu vaut bien ce qui avait été rangé ». Les recherches avec et sans alias partagent --native-slice-max-steps et steps les compte toutes. Une écriture faite par une fonction appelée non suivie sort comme source call, pas comme valeur. Un saut indirect non résolu coupe la remontée sur ce chemin, avec une source unknown ; une sortie par br non résolu d'une fonction suivie donne une source unknown à l'adresse du br. Une zone absolue traverse un appel qui n'est pas un fragment. chain est un témoin, pas l'ensemble des chaînes. State hop: a value put in the state by the function that creates the task, before the first poll, still comes out as init_mem only; a copy into the state by memcpy is followed no more than without the option, and is not a hop target; a write by a called function that is not a fragment is not a hop target either; a write to the state through a pointer that is not an entry register plus a constant (reloaded from the heap, computed) is not seen.
  Sortie texte : une ligne par fonction (elf, bornes, bound), une par requête (at, location, sources_total, tronqué, steps, incomplet), puis une par source : kind, location ou value, insn_addr, call_target, reason, bytes, aliases (alias suivi des adresses, si non vide), et les adresses de chain. With --native-slice-state, the query line adds state, the declared registers and sources_state; a source line adds state followed by its state_stores, if not empty.

ASYNC_GRAPH (async_graph[]) — --native-async-graph <elf|*> avec --native-async-from, --native-async-to ou --native-async-path
  En Rust, une tâche asynchrone ou une fermeture passée par objet trait est une table de méthodes, et le code qui crée l'objet forme l'adresse de sa table : « quelle fonction fabrique quelle table » prolonge le graphe d'appels à travers les appels indirects. Sert à savoir par où l'on passe d'une fonction A à une fonction B. Rien n'est exécuté ; indépendant de --native-disasm. Exemple : --native --native-async-graph='lib/arm64-v8a/libapp.so' --native-async-path=0x2f3c0:0x41a00.
  elf               elfs[].path ; une entrée par ELF retenu. Avec *, chaque ELF AArch64, les autres ignorés ; aucun ELF AArch64 est une erreur. Nommé explicitement : un ELF non AArch64 est une erreur.
  fonction bornée   Règle de LABELS : symbole STT_FUNC défini de .symtab ou .dynsym, sinon FDE de .eh_frame. Les nœuds sont les fonctions bornées, désignées par leur début.
  tables_total      Tables de méthodes de l'ELF, détectées comme VTABLES, avant toute requête.
  call              Arête : F contient un bl ou un b dont la destination est exactement le début de G. Preuve : insn_addr. Un branchement vers l'intérieur d'une fonction n'est pas une arête.
  makes             Arête : F contient une instruction qui forme l'adresse de début d'une table T (adrp et add, adr, comme les références de chaînes), et G est le destructeur ou une méthode de T. Preuve : insn_addr, adrp_addr, table, offset. Une valeur de T qui n'est pas le début d'une fonction bornée ne donne pas d'arête.
  fragment          Fonction bornée à fin connue de 64 octets au plus (fn_end - fn_start), qui n'est le destructeur ni une méthode d'aucune table détectée, et qu'au moins une autre fonction appelle par bl ou b. Une arête qui part d'un fragment F est remplacée par une arête partant de chaque fonction qui appelle F par bl ou b (F exclu), avec via_fragment = début de F. Les arêtes qui mènent à F restent. Une petite fonction qui est le destructeur ou une méthode d'une table détectée, ou qu'aucune autre fonction n'appelle par bl ou b, n'est pas un fragment : elle garde ses arêtes sous son propre début, sans via_fragment, et elles ne sont pas recopiées sur ses appelants.
  queries[]         Dans cet ordre : une requête from si --native-async-from, une requête to si --native-async-to, puis une requête path par couple de --native-async-path.
  kind              from, to ou path.
  from              kind : descendants des fonctions qui contiennent les adresses demandées, en suivant les arêtes dans leur sens, jusqu'à --native-async-depth arêtes.
  to                kind : ascendants des fonctions qui contiennent les adresses demandées, en remontant les arêtes, jusqu'à --native-async-depth arêtes.
  path              kind : plus courts chemins, en nombre d'arêtes, de la fonction qui contient a à celle qui contient b, de --native-async-depth arêtes au plus (défaut 12) ; au plus 16 chemins rendus par couple, tous de longueur minimale.
  requested         Adresses demandées, en hexadécimal : celles de la liste pour from et to, [a, b] pour path.
  resolved          Débuts des fonctions bornées qui les contiennent, doublons retirés pour from et to, [début de a, début de b] pour path.
  nodes_total       from et to : fonctions atteintes, racines comprises ; path : fonctions sur l'un des plus courts chemins, tous comptés ; 0 sans chemin.
  edges_total       from et to : arêtes qui partent (from) ou arrivent (to) à une fonction atteinte à moins de --native-async-depth ; path : arêtes de tous les plus courts chemins.
  paths_total       path seulement : nombre de plus courts chemins, exact (plafonné au plus grand entier), 0 sans chemin.
  truncated         Vrai si nodes, edges ou paths en rendent moins que nodes_total, edges_total ou paths_total.
  nodes[]           Triés par depth puis fn_start ; coupés à --native-async-max (défaut 500). fn_start, fn_end, bound comme LABELS.
  depth             Nombre d'arêtes depuis la racine (from, to) ou depuis la fonction de a (path).
  edges[]           Arêtes dont les deux bouts sont dans nodes, triées par from, to, kind, insn_addr. from, to : débuts des fonctions ; kind : call ou makes.
  insn_addr         call : l'instruction de branchement ; makes : l'instruction qui forme l'adresse de la table.
  adrp_addr         makes : l'ADRP qui a posé la page, absent sinon ou s'il n'y en a pas.
  table             makes : début de la table T.
  offset            makes : décalage de G dans T, 0x0 pour le destructeur, 0x18 et au-delà pour les méthodes.
  via_fragment      Début du fragment d'où part l'arête d'origine ; absent pour une arête directe.
  paths[]           path seulement : chaque chemin rendu, suite d'arêtes de a vers b, mêmes champs que edges ; vide sans chemin ; [] (chemin vide) si a et b sont dans la même fonction.
  stores[]          Mots de données de 8 octets égaux à l'adresse d'une table, lus comme les data_refs de XREFS, pour les tables d'une arête makes rendue ou dont le destructeur ou une méthode est un nœud rendu : table, vaddr du mot. Rendus à part, jamais comme arêtes. Triés par table puis vaddr.
  --native-async-from Adresses hexadécimales, préfixe 0x facultatif, séparées par des virgules, de 1 à 64, doublons retirés.
  --native-async-to Même forme que --native-async-from.
  --native-async-path Couples <a>:<b> d'adresses hexadécimales, séparés par des virgules, de 1 à 64, doublons retirés.
  --native-async-depth Profondeur maximale pour from et to, défaut 4 ; longueur maximale d'un chemin pour path, défaut 12 ; au plus 12.
  --native-async-max Plafond de nœuds rendus par requête, défaut 500 ; nodes_total, edges_total et paths_total restent exacts.
  --native-async-kinds Sous-ensemble de call, makes, séparés par des virgules ; défaut les deux. Appliqué après le remplacement des arêtes de fragment.
  requêtes          Au moins une de --native-async-from, --native-async-to, --native-async-path, sinon refus. Une adresse hors de toute fonction bornée est une erreur de l'ELF, qui la cite.
  adresses          Chaînes hexadécimales préfixées 0x.
  limites           makes dit que F crée un objet dont G est une méthode, pas que G est appelée, ni quand. Une table transmise par un champ de structure ou par un argument échappe au graphe : seule sa création est vue. Les limites de la détection de tables (VTABLES) et de la recherche de références (XREFS) s'appliquent. Un chemin est un chemin possible, pas un chemin exécuté.
  Sortie texte : une ligne par ELF (tables_total), une par requête (kind, requested, resolved, nodes_total, edges_total, paths_total, tronqué), puis une ligne par nœud (depth, bornes), une par arête (from, to, kind, insn_addr, preuve, via), une par chemin (suite des fonctions), une par mot de stores.

FIELDS (fields[]) — --native-fields <elf|*>
  Un désérialiseur généré par serde ou par prost référence le nom de chaque champ dans la même fonction, souvent plusieurs fois : recenser par fonction les noms de champs référencés donne la liste des structures que le binaire lit depuis du JSON ou du protobuf. Le mode ne calcule pas où chaque champ est rangé : sites donne les instructions à partir desquelles le faire avec --native-slice ou --native-symex. Rien n'est exécuté ; indépendant de --native-disasm. Exemple : --native --native-fields='lib/arm64-v8a/libapp.so' --native-fields-name=access_token.
  chaînes           Celles de --native-strings --xrefs, sans motif, à partir de 2 caractères, qui ont au moins une référence dans le code ; leurs références comme LABELS.
  nom de champ candidat Chaîne de 2 à 64 caractères aux bornes prouvées (boundary rust_fatptr ou rust_code), en forme d'identifiant : lettre ASCII ou « _ », puis lettres ASCII, chiffres ou « _ ».
  rattachement      Règle de LABELS : chaque référence à la fonction bornée qui contient l'instruction ; une chaîne référencée dans un fragment (fonction bornée de 64 octets au plus) est aussi rattachée à chacune des fonctions qui l'appellent par bl ou b, via_fragment = début du fragment. Quand le fragment a plus de --native-fields-fragment-fanout appelants, ce rattachement est partagé : ni compté ni rendu.
  désérialiseur candidat Fonction bornée qui référence au moins --native-fields-min noms de champ candidats distincts, rattachements partagés exclus.
  elf               elfs[].path ; une entrée par ELF retenu. Avec *, chaque ELF AArch64, les autres ignorés ; aucun ELF AArch64 est une erreur. Nommé explicitement : un ELF non AArch64 est une erreur.
  functions_total   Désérialiseurs candidats de l'ELF, avant filtres.
  functions_matched Fonctions retenues : les désérialiseurs candidats, ou avec --native-fields-fn les fonctions bornées qui contiennent l'une des adresses, candidates ou non ; puis --native-fields-name.
  truncated         Vrai si functions en rend moins que functions_matched (--native-fields-max).
  functions[]       Triées par fn_start croissant, coupées à --native-fields-max (défaut 1000).
  fn_start, fn_end, bound Bornes de la fonction, comme LABELS.
  struct_names      Chaînes rattachées à la fonction, rattachements partagés exclus, quelle que soit leur borne, en forme de nom de type : 2 à 64 caractères, majuscule ASCII puis lettres ASCII et chiffres (BabaAccountPb) ; dans l'ordre des instructions, doublons retirés.
  fields_count      Nombre d'éléments de fields.
  fields[]          Un élément par couple (chaîne, fragment) de nom de champ candidat non partagé, trié par première adresse d'instruction puis par vaddr ; jamais coupé.
  name              Le nom, tel que la chaîne l'écrit.
  vaddr             Adresse de la chaîne.
  boundary          rust_fatptr ou rust_code, comme --native-strings.
  sites[]           Instructions qui forment l'adresse de la chaîne, dans la fonction ou dans le fragment, triées, doublons retirés.
  sites_count       Nombre d'éléments de sites.
  via_fragment      Début du fragment par lequel le nom est rattaché ; absent pour un rattachement direct.
  callers[]         Appelants directs du début de la fonction : bl et b dont la destination est fn_start, triés par insn_addr ; insn_addr, et function = fn_start, fn_end, bound de la fonction bornée qui les contient, null hors de toute fonction bornée.
  --native-fields-fn Adresses hexadécimales, préfixe 0x facultatif, séparées par des virgules, de 1 à 64, doublons retirés : seulement les fonctions bornées qui contiennent l'une d'elles ; pour elles la condition de candidature ne s'applique pas. Une adresse hors de toute fonction bornée est une erreur de l'ELF, qui la cite.
  --native-fields-name Noms exacts non vides, séparés par des virgules, sensibles à la casse : seulement les fonctions qui référencent l'un d'eux comme nom de champ candidat non partagé.
  --native-fields-min Nombre minimal de noms candidats distincts d'un désérialiseur candidat, défaut 3.
  --native-fields-fragment-fanout Nombre d'appelants au-delà duquel un rattachement par fragment est partagé, défaut 8.
  --native-fields-max Plafond du nombre de fonctions rendues par ELF, défaut 1000 ; functions_total et functions_matched restent exacts.
  filtres           Optionnels, combinés par ET. Un élément mal formé est cité dans l'erreur.
  adresses          Chaînes hexadécimales préfixées 0x.
  limites           Un identifiant référencé n'est pas forcément un champ : nom de colonne, clé de configuration, variante d'énumération ont la même forme. Une fonction qui lit ses noms par une table de données et non par des adresses formées dans le code échappe au mode. Le mode ne dit pas où un champ est rangé ni son type. Les limites des références de chaînes (LABELS) et du rattachement par fragment s'appliquent.
  Sortie texte : une ligne par ELF (functions_total, functions_matched, tronqué), une ligne par fonction (bornes, bound, fields_count, struct_names, appelants), puis une ligne par champ : name, vaddr, boundary, sites, « via » et le fragment s'il y a lieu.

VCALLS (vcalls[]) — --native-vcalls <elf|*> --native-vcalls-slot=<offset>[,<offset>...]
  Indirect calls (blr, br) of an AArch64 ELF whose target register holds a value loaded from one of the requested offsets: the calls of the method at +offset of a method table, such as a Rust vtable (VTABLES). --native-find gives the loads and --native-vtables the tables; this mode pairs a load with the blr or br that uses it. Nothing is executed; independent of --native-disasm. Example: --native --native-vcalls='lib/arm64-v8a/libapp.so' --native-vcalls-slot=0x18,0x20.
  sites             Every 4-byte aligned word of the executable sections, walked as in FIND, whose bits are those of br, blr, ret or their authenticated forms (braa, blraa…), or of bl, then decoded; only br and blr through a register x0..x30, and bl whose destination is a tail fragment, are kept.
  block             Instructions run in address order from a block start to the site. Block start: a bounded function start (rule of LABELS), a junction, or the instruction after b, br, ret, brk, hlt, udf, after a word the decoder refuses, or after a word outside the executable LOAD segments. A conditional branch does not end a block: its fallthrough keeps the state.
  junction          Destination of a b, b.cond, bc.cond, cbz, cbnz, tbz or tbnz anywhere in the code, collected in the same pass as the sites. At a junction every register and every stack slot is reset to unknown, even when all predecessors carry the same value: deliberately conservative.
  state             For each register x0..x30: unknown, or loaded = the 8-byte load that wrote it (address, base register, offset), the fragment it was made in, and the load that had written its base register when known. Plus a table of stack slots: offset from sp to loaded value.
  rules             Applied in address order, with the decoder of LISTING. ldr, ldur, pre- or post-indexed forms, ldp and their variants that write an 8-byte general register from [xM, #off]: the register becomes loaded {xM, off, address}, its table being the value of xM before the instruction when xM was loaded; ldp gives off and off+8. With base sp: the register takes the stack slot at that offset, unknown if there is none. mov xA, xB (64-bit orr with xzr, unshifted): copy. str or stp of 8-byte general registers to [sp, #k]: slot k takes the stored value. Any other store with base sp clears the slots it overlaps; any write to sp clears the table. Any other instruction that writes a general register (narrower load, other address form, arithmetic, svc for x0) makes it unknown.
  fragment          Bounded function that starts exactly at the destination of a bl, of known end, of at most 64 bytes, every word decoded, with no bl, blr, br, svc, brk, hlt, udf nor branch outside its bounds, and at least one ret: the externalised piece of the binaries this mode targets (« ldr x10, [x9, #0x10] ; ldr x9, [x9, #off] ; ret »). Straight line (no branch at all): its instructions up to the first ret are applied to the caller's state with the same rules, their loads tagged with via_fragment, then x30 becomes unknown. With internal branches: each register one of its instructions writes, and x30, becomes unknown, and the stack table is cleared.
  tail fragment     Checked before fragment. Bounded function that starts exactly at the destination of a bl, of known end, of at most 64 bytes, whose instructions from its start up to its first br through a register x0..x30 (or an authenticated form) are all decoded and fall through to the next one, with no svc: no b, b.cond, cbz, cbnz, tbz, tbnz, bl, blr, ret, brk, hlt nor udf before that br. What follows the br within its bounds is not read; no ret is required. This is the dominant form in the binaries this mode targets (caller « ldr x9, [x8, #0x18] ; bl F », F « add x8, sp, #0xd0 ; mov x1, x21 ; br x9 »). On a bl to it: its instructions before the br are applied to the caller's state with the same rules, their loads tagged with the fragment; if the br register is then loaded with an offset among --native-vcalls-slot, the bl is a match; then, in every case, x0..x18 and x30 become unknown and the stack table is cleared, as for a call. The br of the fragment stays a site, examined from the fragment start; a match there whose load is the load of a match found at a bl to the fragment is not counted again.
  call              bl to anything but a fragment or a tail fragment, and every blr: x0..x18 and x30 become unknown (AAPCS64) and the stack table is cleared; x19..x29 keep their value.
  match             blr xN or br xN whose register is loaded, just before the instruction, with an offset among --native-vcalls-slot; or bl to a tail fragment whose br register is so loaded once the fragment's instructions before the br are applied.
  elf               elfs[].path; one entry per selected ELF. With *, every AArch64 ELF, the others ignored; no AArch64 ELF is an error. Named explicitly: a non-AArch64 ELF is an error.
  matches_total     Matches that pass every filter, before --native-vcalls-max.
  functions_total   Bounded functions that hold at least one match.
  truncated         True if matches holds fewer than matches_total (--native-vcalls-max).
  functions[]       Sorted by fn_start ascending, never cut by --native-vcalls-max. fn_start, fn_end, bound as LABELS.
  counts[]          One element per requested offset with at least one match in the function, in the order of --native-vcalls-slot: slot; calls = number of matches at that offset.
  matches[]         Unshared matches sorted by call_addr ascending, then shared ones in the same order; cut at --native-vcalls-max (default 2000), hence on unshared ones first.
  fn_start, fn_end  Bounded function that holds call_addr, as LABELS, hence the caller's for a match at a bl to a tail fragment; both null outside any bounded function.
  call_addr         Address of the blr or br; of the bl in the caller for a match through a tail fragment.
  jump_addr         Matches through a tail fragment only: address of the fragment's br.
  mnemonic          Mnemonic of the indirect branch, as the decoder of LISTING writes it (blr, br, blraa…): the fragment's br for a match through a tail fragment.
  target_reg        Register that branch goes through: x0 to x30.
  slot              Offset of the load that wrote target_reg, hence one of the requested offsets: 0x hexadecimal, preceded by « - » when negative.
  load_addr         Address of that load; inside the fragment when load_in_fragment is true.
  via_fragment      For a match through a tail fragment, the start of that fragment, wherever the load was made; otherwise the start of the fragment in which the load was made, absent for a load made in the function itself.
  load_in_fragment  Present with via_fragment: true when the load was made in that fragment; false when it was made before the bl, in the caller or in another fragment the caller reached.
  shared            True when via_fragment is present and the fragment has more than --native-vcalls-fragment-fanout calling functions, false otherwise. A shared match is counted like the others and rendered after them.
  fragment_callers  Shared matches only: number of distinct bounded functions holding a bl or b whose destination is exactly the fragment start (call and jump code_refs of XREFS, one more pass over the code), the fragment itself excepted.
  table_src         Present when the base register of the slot load was itself loaded at that point: the load that produced the table pointer.
  self_src          Present when x0 is loaded just before the indirect branch (for a match through a tail fragment, once the fragment's instructions are applied): the load that wrote it, usually the receiver passed to the method.
  insn_addr, base, off Fields of table_src and self_src: address of the load, its base register (x0..x30), its offset written as slot.
  --native-vcalls-slot Mandatory. Hexadecimal offsets, 0x prefix optional, - sign allowed, separated by commas, 1 to 16, duplicates removed, as --native-find-off. A negative one is written with « = »: --native-vcalls-slot=-0x8.
  --native-vcalls-in Hexadecimal addresses, 0x prefix optional, separated by commas, 1 to 64, duplicates removed: keep only the bounded functions that hold one of them; a site outside any bounded function is then dropped.
  --native-vcalls-max Cap on the matches rendered per ELF, default 2000; matches_total, functions_total and functions[] stay exact.
  --native-vcalls-fragment-fanout Number of calling functions beyond which the matches loaded in a fragment are shared, default 8; same meaning as --native-labels-fragment-fanout.
  filters           Combined with AND. A malformed element is quoted in the error.
  addresses         Hexadecimal strings prefixed with 0x.
  limits            Candidates, not proven targets: an offset alone does not name a table, the same offset serves every table and every structure, and a pointer reloaded at a requested offset through x29 or any other register is a match too. State is lost at junctions: a load made in one block and called in another escapes the mode, as does a value carried across a loop head or the join of an if. A load made in the caller and branched through by a tail fragment it reaches by bl is a match; a tail fragment reached by b, or whose br comes after a branch or a call, is not applied, and its br is then examined from the fragment start only. A target passed through memory other than the sp-based slots of the same block (heap, global, frame accessed through x29), or computed (add, indexed table), escapes the mode. Only a bl to a fragment is applied: a slot loaded into a scratch register before any other call and used after it is missed. Register effects are those of the shared decoder: an instruction it does not model as writing a register keeps the previous value. The walk limits of FIND apply to the sites. AArch64 only.
  Text output: one line per ELF (matches_total, functions_total, truncated), one line per function (bounds, bound, then slot:calls for each offset), then one line per match: call_addr, mnemonic, target_reg, slot, load_addr, « via » and the fragment, « jump » and jump_addr, « shared » with fragment_callers, « table » and « self » as insn_addr base+off, then the function or « no function ».
";

/// Légende autonome : chaque champ, statut, catégorie et anomalie de `--native`.
pub fn legend() -> String {
    let mut out = String::from(LEGEND);
    out.push_str("\nTABLE DES IMPORTS (nom exact ; * final = préfixe)\n");
    for (category, patterns) in IMPORT_CATEGORIES {
        out.push_str(&format!("  {category:<15} {patterns}\n"));
    }
    out.push_str(&format!("  jni             {JNI_EXPORTS} (exports)\n"));
    out.push_str(&format!("\nCOMMANDES SHELL\n  {SHELL_COMMANDS}\n"));
    out.push_str(&format!("\nRACINES JAVA\n  {JAVA_PACKAGE_ROOTS}\n"));
    let source = jni_table::JNI_SOURCE;
    let jni = format!("\nTABLE JNIEnv (jni_calls[].index)\n  {source}\n");
    out.push_str(&jni);
    let vm = jni_table::JNI_INVOKE_INTERFACE[jni_table::INVOKE_RESERVED_SLOTS..].join(" ");
    let vm = format!("\nTABLE JavaVM (jni_calls[].index, form cxx_wrapper)\n  {vm}\n");
    out.push_str(&vm);
    let noreturn = disasm::NORETURN_IMPORTS.join(" ");
    let section = format!("\nIMPORTS SANS RETOUR (--native-disasm)\n  {noreturn}\n");
    out.push_str(&section);
    let runtime = disasm::RUNTIME_PREFIXES.join(" ");
    let section = format!("\nRUNTIME EXCLU (--native-roots exports, préfixes)\n  {runtime}\n");
    out.push_str(&section);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use object::elf::{SHT_DYNAMIC, SHT_PROGBITS, SHT_RELA, SHT_STRTAB};

    fn put(buf: &mut [u8], at: usize, bytes: &[u8]) {
        buf[at..at + bytes.len()].copy_from_slice(bytes);
    }

    // ELF64 AArch64 minimal. Segment r-x : en-têtes, .text, .rodata, .rela.dyn.
    // Segment rw- décalé de RW_BIAS : .dynamic, .data.rel.ro (un triplet à zéro).
    const TEXT: usize = 0x100;
    const RODATA: usize = 0x110;
    const RELA: usize = 0x120;
    const DYNAMIC: usize = 0x170;
    const RELRO: usize = 0x1b0;
    const SHSTRTAB: usize = 0x1c8;
    const RW_BIAS: u64 = 0x1_0000;
    const NAMES: &[u8] = b"\0.text\0.rodata\0.rela.dyn\0.dynamic\0.data.rel.ro\0.shstrtab\0";

    // (nom, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_entsize)
    type Shdr = (&'static str, u32, u64, u64, usize, usize, u64);

    fn name_offset(name: &str) -> u32 {
        let at = NAMES
            .windows(name.len())
            .position(|w| w == name.as_bytes())
            .unwrap();
        at as u32
    }

    fn phdr(
        buf: &mut [u8],
        index: usize,
        p_type: u32,
        flags: u32,
        offset: usize,
        vaddr: u64,
        size: usize,
    ) {
        let at = 64 + index * 56;
        put(buf, at, &p_type.to_le_bytes());
        put(buf, at + 4, &flags.to_le_bytes());
        put(buf, at + 8, &(offset as u64).to_le_bytes());
        put(buf, at + 16, &vaddr.to_le_bytes());
        put(buf, at + 24, &vaddr.to_le_bytes());
        put(buf, at + 32, &(size as u64).to_le_bytes());
        put(buf, at + 40, &(size as u64).to_le_bytes());
        put(buf, at + 48, &8u64.to_le_bytes());
    }

    fn shdr(buf: &mut [u8], at: usize, section: &Shdr) {
        let &(name, sh_type, flags, addr, offset, size, entsize) = section;
        put(buf, at, &name_offset(name).to_le_bytes());
        put(buf, at + 4, &sh_type.to_le_bytes());
        put(buf, at + 8, &flags.to_le_bytes());
        put(buf, at + 16, &addr.to_le_bytes());
        put(buf, at + 24, &(offset as u64).to_le_bytes());
        put(buf, at + 32, &(size as u64).to_le_bytes());
        put(buf, at + 48, &1u64.to_le_bytes());
        put(buf, at + 56, &entsize.to_le_bytes());
    }

    /// `with_dynamic` : relocations trouvées par PT_DYNAMIC ; sinon par la seule
    /// section .rela.dyn.
    fn aarch64_fixture(with_dynamic: bool) -> Vec<u8> {
        let rw = |offset: usize| RW_BIAS + offset as u64;
        let sections: [Shdr; 6] = [
            (".text", SHT_PROGBITS, 6, TEXT as u64, TEXT, 16, 0),
            (".rodata", SHT_PROGBITS, 2, RODATA as u64, RODATA, 9, 0),
            (".rela.dyn", SHT_RELA, 2, RELA as u64, RELA, 72, 24),
            (".dynamic", SHT_DYNAMIC, 3, rw(DYNAMIC), DYNAMIC, 64, 16),
            (".data.rel.ro", SHT_PROGBITS, 3, rw(RELRO), RELRO, 24, 0),
            (".shstrtab", SHT_STRTAB, 0, 0, SHSTRTAB, NAMES.len(), 0),
        ];
        let shoff = (SHSTRTAB + NAMES.len()).next_multiple_of(8);
        let mut buf = vec![0u8; shoff + 64 * (sections.len() + 1)];

        put(&mut buf, 0, b"\x7FELF\x02\x01\x01");
        put(&mut buf, 16, &elf::ET_DYN.to_le_bytes());
        put(&mut buf, 18, &elf::EM_AARCH64.to_le_bytes());
        put(&mut buf, 20, &1u32.to_le_bytes());
        put(&mut buf, 32, &64u64.to_le_bytes());
        put(&mut buf, 40, &(shoff as u64).to_le_bytes());
        put(&mut buf, 52, &64u16.to_le_bytes());
        put(&mut buf, 54, &56u16.to_le_bytes());
        let phnum: u16 = if with_dynamic { 3 } else { 2 };
        put(&mut buf, 56, &phnum.to_le_bytes());
        put(&mut buf, 58, &64u16.to_le_bytes());
        put(&mut buf, 60, &(sections.len() as u16 + 1).to_le_bytes());
        put(&mut buf, 62, &(sections.len() as u16).to_le_bytes());

        let rx = elf::PF_R | elf::PF_X;
        let rwf = elf::PF_R | elf::PF_W;
        let dyn_at = rw(DYNAMIC);
        let rw_size = SHSTRTAB - DYNAMIC;
        phdr(&mut buf, 0, elf::PT_LOAD, rx, 0, 0, RELA + 72);
        phdr(&mut buf, 1, elf::PT_LOAD, rwf, DYNAMIC, dyn_at, rw_size);
        phdr(&mut buf, 2, elf::PT_DYNAMIC, rwf, DYNAMIC, dyn_at, 64);

        for i in 0..4 {
            put(&mut buf, TEXT + 4 * i, &0xd65f_03c0u32.to_le_bytes());
        }
        put(&mut buf, RODATA, b"foo\0(I)V\0");

        let info = u64::from(elf::R_AARCH64_RELATIVE).to_le_bytes();
        let targets = [(0usize, RODATA), (8, RODATA + 4), (16, TEXT)];
        for (i, (slot, target)) in targets.into_iter().enumerate() {
            let at = RELA + 24 * i;
            put(&mut buf, at, &rw(RELRO + slot).to_le_bytes());
            put(&mut buf, at + 8, &info);
            put(&mut buf, at + 16, &(target as u64).to_le_bytes());
        }

        let dynamic = [
            (elf::DT_RELA, RELA as u64),
            (elf::DT_RELASZ, 72),
            (elf::DT_RELAENT, 24),
            (elf::DT_NULL, 0),
        ];
        for (i, (tag, value)) in dynamic.into_iter().enumerate() {
            put(&mut buf, DYNAMIC + 16 * i, &u64::from(tag).to_le_bytes());
            put(&mut buf, DYNAMIC + 16 * i + 8, &value.to_le_bytes());
        }

        put(&mut buf, SHSTRTAB, NAMES);
        for (i, section) in sections.iter().enumerate() {
            shdr(&mut buf, shoff + 64 * (i + 1), section);
        }
        buf
    }

    fn foo_entry() -> RegisteredMethod {
        RegisteredMethod {
            name: "foo".into(),
            signature: "(I)V".into(),
            fn_offset: "0x100".into(),
            table_offset: "0x101b0".into(),
            thumb: false,
        }
    }

    #[test]
    fn table_rebuilt_through_rela_relative_from_pt_dynamic() {
        let report = analyze_elf("lib/arm64-v8a/libt.so", &aarch64_fixture(true));
        assert!(report.anomalies.is_empty(), "{:?}", report.anomalies);
        assert_eq!(report.elf_type, "dyn");
        assert!(report.pie && report.stripped);
        assert_eq!(report.segments.len(), 3);
        assert_eq!(report.jni.registered, vec![foo_entry()]);
        assert_eq!(report.jni.jni_registration, "tables_found");
        assert_eq!(report.strings.jni_signatures.items, vec!["(I)V"]);
    }

    /// Une table JNI reconstruite, mais aucun DEX : binding reste vide.
    #[test]
    fn raw_elf_is_analyzed_alone_without_binding() {
        let bytes = aarch64_fixture(true);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libt.so");
        std::fs::write(&path, &bytes).unwrap();
        assert!(is_elf_file(&path));

        let report = analyze_elf_file(&path, &[], None).unwrap();
        assert!(!report.dex_available);
        assert!(report.dex_sources.is_empty());
        assert_eq!(report.sha256, format!("{:x}", Sha256::digest(&bytes)));
        assert_eq!(report.elfs.len(), 1);
        let elf = &report.elfs[0];
        assert_eq!((elf.path.as_str(), elf.origin), ("libt.so", ORIGIN_RAW));
        assert!(elf.anomalies.is_empty(), "{:?}", elf.anomalies);
        assert_eq!(elf.jni.registered, vec![foo_entry()]);
        assert!(report.binding.is_empty());
        assert_eq!(report.summary.native_methods_declared, 0);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
    }

    #[test]
    fn table_rebuilt_from_rela_section_without_pt_dynamic() {
        let report = analyze_elf("lib/arm64-v8a/libt.so", &aarch64_fixture(false));
        assert!(report.anomalies.is_empty(), "{:?}", report.anomalies);
        assert_eq!(report.segments.len(), 2);
        assert_eq!(report.jni.registered, vec![foo_entry()]);
    }

    #[test]
    fn no_table_without_relocations() {
        let mut bytes = aarch64_fixture(true);
        bytes[RELA..RELA + 72].fill(0);
        let report = analyze_elf("lib/arm64-v8a/libt.so", &bytes);
        assert!(report.jni.registered.is_empty());
        assert_eq!(report.jni.jni_registration, "none");
    }

    #[test]
    fn unreadable_elf_is_reported_not_fatal() {
        let mut bytes = aarch64_fixture(true);
        put(&mut bytes, 54, &12u16.to_le_bytes());
        let report = analyze_elf("assets/x", &bytes);
        assert_eq!(report.sha256.len(), 64);
        let has = |code: &str| report.anomalies.iter().any(|a| a.starts_with(code));
        assert!(has("elf_unreadable: "));
        assert!(has("elf_outside_lib: "));
    }

    fn load(offset: u64, vaddr: u64, size: u64, flags: u32) -> Segment {
        Segment {
            p_type: elf::PT_LOAD,
            flags,
            vaddr,
            memsz: size,
            offset,
            filesz: size,
        }
    }

    #[test]
    fn thumb_bit_cleared_on_arm32_with_in_place_addends() {
        let mut data = vec![0u8; 0x60];
        put(&mut data, 0x10, b"bar\0(J)Z\0");
        for (i, word) in [0x10u32, 0x14, 0x21].into_iter().enumerate() {
            put(&mut data, 0x40 + 4 * i, &word.to_le_bytes());
        }
        let image = Image {
            data: &data,
            ptr_size: 4,
            big_endian: false,
            machine: elf::EM_ARM,
            segments: vec![
                load(0, 0, 0x40, elf::PF_R | elf::PF_X),
                load(0x40, 0x1040, 0x20, elf::PF_R | elf::PF_W),
            ],
            sections: Vec::new(),
        };
        let found = scan_jni_tables(&image, &HashMap::new());
        let expected = RegisteredMethod {
            name: "bar".into(),
            signature: "(J)Z".into(),
            fn_offset: "0x20".into(),
            table_offset: "0x1040".into(),
            thumb: true,
        };
        assert_eq!(found, vec![expected]);
    }

    /// Table SWIG {method, signature} dont les chaînes partagent le segment
    /// exécutable : lue par pas de trois, elle passerait pour une table JNI.
    #[test]
    fn swig_director_tables_are_not_jni_entries() {
        let mut data = vec![0u8; 0x70];
        put(&mut data, 0x00, b"SwigDirector_A_run\0");
        put(&mut data, 0x14, b"(LA;)V\0");
        put(&mut data, 0x20, b"SwigDirector_A_get\0");
        put(&mut data, 0x34, b"(LA;)I\0");
        for (i, word) in [0x00u32, 0x14, 0x20, 0x34].into_iter().enumerate() {
            put(&mut data, 0x60 + 4 * i, &word.to_le_bytes());
        }
        let image = Image {
            data: &data,
            ptr_size: 4,
            big_endian: false,
            machine: elf::EM_ARM,
            segments: vec![
                load(0, 0, 0x60, elf::PF_R | elf::PF_X),
                load(0x60, 0x1060, 0x10, elf::PF_R | elf::PF_W),
            ],
            sections: Vec::new(),
        };
        assert!(scan_jni_tables(&image, &HashMap::new()).is_empty());
        let upcall = |name: &str, signature: &str| SwigUpcall {
            name: name.into(),
            signature: signature.into(),
            table_offset: "0x1060".into(),
        };
        let expected = vec![
            upcall("SwigDirector_A_run", "(LA;)V"),
            upcall("SwigDirector_A_get", "(LA;)I"),
        ];
        assert_eq!(scan_swig_tables(&image, &HashMap::new()), expected);
    }

    #[test]
    fn relr_bitmap_relocates_the_marked_slots() {
        let data = vec![0u8; 0x40];
        let image = Image {
            data: &data,
            ptr_size: 8,
            big_endian: false,
            machine: elf::EM_AARCH64,
            segments: vec![load(0, 0x1000, 0x40, elf::PF_R | elf::PF_W)],
            sections: Vec::new(),
        };
        let mut slots = HashMap::new();
        apply_relr(&image, &[0x1000, 0b1011], &mut slots);
        let mut keys: Vec<u64> = slots.keys().copied().collect();
        keys.sort_unstable();
        assert_eq!(keys, vec![0x1000, 0x1008, 0x1018]);
    }

    type Demangled = (String, String, Option<String>);

    fn demangled(symbol: &str) -> Option<Demangled> {
        demangle_jni(symbol).map(|e| (e.class, e.method, e.signature))
    }

    fn expect(class: &str, method: &str, signature: Option<&str>) -> Option<Demangled> {
        Some((class.into(), method.into(), signature.map(String::from)))
    }

    #[test]
    fn demangle_short_names() {
        assert_eq!(
            demangled("Java_com_foo_Bar_baz"),
            expect("Lcom/foo/Bar;", "baz", None)
        );
        assert_eq!(demangled("Java_Foo_bar"), expect("LFoo;", "bar", None));
    }

    #[test]
    fn demangle_escapes() {
        assert_eq!(
            demangled("Java_com_my_1app_Main_do_1it"),
            expect("Lcom/my_app/Main;", "do_it", None)
        );
        assert_eq!(
            demangled("Java_com_foo_Bar_caf_000e9"),
            expect("Lcom/foo/Bar;", "café", None)
        );
        assert_eq!(
            demangled("Java_com_foo_Bar_baz__Ljava_lang_String_2_3I"),
            expect("Lcom/foo/Bar;", "baz", Some("(Ljava/lang/String;[I)"))
        );
    }

    #[test]
    fn demangle_overloads() {
        assert_eq!(
            demangled("Java_com_foo_Bar_baz__I"),
            expect("Lcom/foo/Bar;", "baz", Some("(I)"))
        );
        assert_eq!(
            demangled("Java_com_foo_Bar_baz__"),
            expect("Lcom/foo/Bar;", "baz", Some("()"))
        );
    }

    #[test]
    fn demangle_rejects_malformed() {
        for symbol in [
            "Java_Foo",
            "Java_com_foo_Bar_baz_",
            "Java_a_B_x_0zzzz",
            "Java_a_B_x_0+abc",
            "Java_a_B_x__I__J",
            "Java_a__b",
            "NotJava_a_B",
        ] {
            assert_eq!(demangled(symbol), None, "{symbol}");
        }
    }

    #[test]
    fn jni_signature_grammar() {
        for valid in [
            "()V",
            "(I)V",
            "(V)V",
            "(Ljava/lang/String;[I)Z",
            "([[Ljava/lang/Object;J)[B",
        ] {
            assert!(is_jni_signature(valid), "{valid}");
        }
        for invalid in [
            "",
            "I",
            "(I)",
            "(I",
            "(I)VV",
            "()[",
            "(L;)V",
            "(Ljava/lang/String)V",
            "(Q)V",
            "foo(I)V",
        ] {
            assert!(!is_jni_signature(invalid), "{invalid}");
        }
    }

    #[test]
    fn entropy_bounds() {
        assert!(shannon_entropy(&[0x41; 4096]).abs() < 1e-12);
        let all: Vec<u8> = (0..=255).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-12);
        assert!(shannon_entropy(&[]).abs() < 1e-12);
    }

    #[test]
    fn imports_fall_in_fixed_categories() {
        assert_eq!(import_category("execlp"), Some("process"));
        assert_eq!(import_category("process_vm_writev"), Some("injection"));
        assert_eq!(import_category("android_dlopen_ext"), Some("dynload"));
        assert_eq!(import_category("mprotect"), Some("memory"));
        assert_eq!(import_category("sendto"), Some("network"));
        assert_eq!(import_category("EVP_EncryptInit_ex"), Some("crypto"));
        assert_eq!(import_category("inotify_add_watch"), Some("anti_analysis"));
        assert_eq!(import_category("openat"), Some("file"));
        assert_eq!(import_category("opendir"), None);
        assert_eq!(import_category("malloc"), None);

        let mut imports = Imports::default();
        for symbol in ["system", "socket", "malloc", "free"] {
            imports.add(symbol);
        }
        assert_eq!(imports.process, vec!["system"]);
        assert_eq!(imports.network, vec!["socket"]);
        assert_eq!(imports.other_count, 2);
    }

    #[test]
    fn strings_are_classified() {
        let mut s = Strings::default();
        for text in [
            "/system/bin/sh",
            "su -c id",
            "http://c2.example/gate",
            "connect 10.0.0.1:443",
            "999.1.1.1",
            "Lcom/foo/Bar;",
            "org/bar/Baz$Inner",
            "(Ljava/lang/String;)V",
            "I am here",
            "%s://%s",
        ] {
            classify_string(text, &mut s);
        }
        assert_eq!(s.paths.items, vec!["/system/bin/sh"]);
        assert_eq!(s.shell.items, vec!["su -c id"]);
        assert_eq!(s.urls.items, vec!["http://c2.example/gate"]);
        assert_eq!(s.ips.items, vec!["connect 10.0.0.1:443"]);
        assert_eq!(
            s.java_classes.items,
            vec!["Lcom/foo/Bar;", "org/bar/Baz$Inner"]
        );
        assert_eq!(s.jni_signatures.items, vec!["(Ljava/lang/String;)V"]);
    }

    #[test]
    fn string_buckets_are_capped_but_counted() {
        let mut bucket = StringBucket::default();
        for i in 0..STRINGS_CAP + 7 {
            bucket.push(&format!("/data/{i}"));
        }
        assert_eq!(bucket.total, STRINGS_CAP + 7);
        assert_eq!(bucket.items.len(), STRINGS_CAP);
    }

    fn native(class: &str, name: &str, params: &str, ret: &str) -> NativeMethod {
        NativeMethod {
            class: class.into(),
            name: name.into(),
            params: params.into(),
            ret: ret.into(),
        }
    }

    #[test]
    fn natives_of_several_sources_are_merged_without_duplicates() {
        let apk = vec![
            native("Lcom/foo/A;", "f", "(I)", "V"),
            native("Lcom/foo/A;", "g", "()", "V"),
        ];
        let extra = vec![
            native("Lcom/foo/A;", "g", "()", "V"),
            native("Lcom/foo/A;", "g", "(I)", "V"),
            native("Lcom/foo/B;", "g", "()", "V"),
        ];
        let merged = merge_natives(vec![apk, extra]);
        let expected = vec![
            native("Lcom/foo/A;", "f", "(I)", "V"),
            native("Lcom/foo/A;", "g", "()", "V"),
            native("Lcom/foo/A;", "g", "(I)", "V"),
            native("Lcom/foo/B;", "g", "()", "V"),
        ];
        assert_eq!(merged, expected);
    }

    fn export(symbol: &str, address: u64) -> StaticExport {
        StaticExport {
            address,
            ..demangle_jni(symbol).unwrap()
        }
    }

    fn entry(name: &str, signature: &str, fn_offset: &str) -> RegisteredMethod {
        RegisteredMethod {
            name: name.into(),
            signature: signature.into(),
            fn_offset: fn_offset.into(),
            table_offset: "0x9000".into(),
            thumb: false,
        }
    }

    fn statuses(rows: &[Binding], java: &str) -> Vec<&'static str> {
        rows.iter()
            .filter(|r| r.java == java)
            .map(|r| r.status)
            .collect()
    }

    #[test]
    fn binding_statuses() {
        let natives = vec![
            native("Lcom/foo/Bar;", "stat", "(I)", "V"),
            native("Lcom/foo/Bar;", "reg", "(Ljava/lang/String;)", "Z"),
            native("Lcom/foo/A;", "dup", "()", "V"),
            native("Lcom/foo/B;", "dup", "()", "V"),
            native("Lcom/foo/Bar;", "none", "()", "V"),
            native("Lcom/foo/Bar;", "ov", "(I)", "V"),
        ];
        let mut lib = ElfReport::new("lib/arm64-v8a/libx.so", &[]);
        lib.jni.static_exports = vec![
            export("Java_com_foo_Bar_stat", 0x1000),
            export("Java_com_foo_Bar_ov__I", 0x1100),
            export("Java_com_foo_Bar_ov__J", 0x1200),
            export("Java_com_foo_Gone_x", 0x1300),
        ];
        lib.jni.registered = vec![
            entry("reg", "(Ljava/lang/String;)Z", "0x2000"),
            entry("dup", "()V", "0x2100"),
            entry("orphan", "(J)J", "0x2200"),
        ];
        let mut packed = ElfReport::new("assets/libpack.so", &[]);
        packed.jni.static_exports = vec![export("Java_com_foo_Bar_none", 0x3000)];

        let rows = bind(&natives, &[lib, packed]);

        assert_eq!(
            statuses(&rows, "Lcom/foo/Bar;->stat(I)V"),
            vec![STATUS_STATIC]
        );
        assert_eq!(
            statuses(&rows, "Lcom/foo/Bar;->ov(I)V"),
            vec![STATUS_STATIC]
        );
        assert_eq!(
            statuses(&rows, "Lcom/foo/Bar;->reg(Ljava/lang/String;)Z"),
            vec![STATUS_REGISTERED]
        );
        assert_eq!(
            statuses(&rows, "Lcom/foo/Bar;->none()V"),
            vec![STATUS_UNBOUND]
        );
        for java in ["Lcom/foo/A;->dup()V", "Lcom/foo/B;->dup()V"] {
            let row = rows.iter().find(|r| r.java == java).unwrap();
            assert_eq!(row.status, STATUS_AMBIGUOUS);
            assert_eq!(
                row.candidates,
                vec!["Lcom/foo/A;->dup()V", "Lcom/foo/B;->dup()V"]
            );
            assert_eq!(row.fn_offset.as_deref(), Some("0x2100"));
        }
        for java in ["Lcom/foo/Bar;->ov(J)", "Lcom/foo/Gone;->x", "?->orphan(J)J"] {
            assert_eq!(statuses(&rows, java), vec![STATUS_UNCLAIMED], "{java}");
        }

        let stat = rows
            .iter()
            .find(|r| r.java == "Lcom/foo/Bar;->stat(I)V")
            .unwrap();
        assert_eq!(stat.elf.as_deref(), Some("lib/arm64-v8a/libx.so"));
        assert_eq!(stat.elf_sha256.as_ref().map(String::len), Some(64));
        assert_eq!(stat.fn_offset.as_deref(), Some("0x1000"));
        assert!(rows
            .iter()
            .all(|r| r.elf.as_deref() != Some("assets/libpack.so")));

        assert_eq!(
            summarize(&rows, natives.len(), 2),
            Summary {
                elf_count: 2,
                native_methods_declared: 6,
                bound_static: 2,
                bound_registered: 1,
                ambiguous: 2,
                unbound: 1,
                unclaimed: 3,
            }
        );
    }

    #[test]
    fn legend_defines_every_label() {
        let legend = legend();
        let labels = [
            STATUS_STATIC,
            STATUS_REGISTERED,
            STATUS_AMBIGUOUS,
            STATUS_UNBOUND,
            STATUS_UNCLAIMED,
            "tables_found",
            "unresolved",
            "res_raw",
            "abi_mismatch",
            "elf_outside_lib",
            "section_headers_absent",
            "section_headers_invalid",
            "section_headers_incoherent",
            "dynamic_unreadable",
            "entry_outside_exec",
            "section_wx",
            "segment_wx",
            "high_entropy_exec",
            "relocation_unsupported",
            "relocation_unreadable",
            "jni_export_malformed",
            "elf_unreadable",
            "form",
            "unresolved_reason",
            "TABLE JavaVM",
            "swig_director_upcalls",
            SWIG_DIRECTOR_PREFIX,
            ORIGIN_RAW,
            "dex_available",
            "dex_sources",
            "--native-dex",
            "listings",
            "--native-listing",
            "empty",
            "user_root",
            "export",
            "--native-root",
            "--native-roots exports",
            "RUNTIME EXCLU",
            "BranchWritePC",
            "string_index",
            "string_index_mode",
            "mapping_symbols",
            "function_modes",
            "default_thumb",
            "function_source",
            "prologue",
            "HEURISTIQUE",
            "(invalid)",
        ];
        for label in labels {
            assert!(legend.contains(label), "{label}");
        }
        for (category, _) in IMPORT_CATEGORIES {
            assert!(legend.contains(category), "{category}");
        }
        for (category, _) in Strings::default().categories() {
            assert!(legend.contains(category), "{category}");
        }
        assert!(legend.contains(&format!("supérieure à {PACKING_ENTROPY} bits")));
        assert!(legend.contains(&format!("les {STRINGS_CAP} premières")));
    }
}
