//! Désassembleur LISIBLE d'une ou plusieurs classes d'un DEX (ou APK).
//!
//! POURQUOI CE MODULE
//! ------------------
//! `--diff-dex` répond à « ces deux binaires sont-ils le même code ? » par un
//! chiffre, mais il est structurellement AVEUGLE aux opérandes : son empreinte
//! ne hache que `ins.mnemonic()`. Deux classes qui ne diffèrent que par une
//! chaîne littérale ou par la méthode appelée ont donc la MÊME empreinte — un
//! changement d'hôte C2 passerait à 1.0.
//!
//! Quand le diff désigne une classe divergente, il faut donc pouvoir la LIRE, et
//! la lire avec ses opérandes résolues. C'est ce que fait ce module.
//!
//! CE QUE C'EST, ET CE QUE CE N'EST PAS
//! ------------------------------------
//! C'est un **désassembleur** : une instruction Dalvik par ligne, avec les
//! `type@` / `string@` / `method@` / `field@` résolus en clair contre les pools
//! du DEX. Format proche du smali, sans en être.
//!
//! Ce n'est **PAS un décompilateur**. Aucune reconstruction de flot de contrôle
//! (boucles, `try`/`catch`, `switch` compactés), aucune inférence de types sur
//! registres, aucune remontée en Java. Pour ça, JADX — ce module ne cherche pas
//! à le remplacer.
//!
//! EMPREINTE DE MÉTHODE
//! --------------------
//! Chaque méthode porte l'empreinte d'opcodes calculée **exactement comme dans
//! `diff_dex.rs`** (hachage de la séquence de mnémoniques seuls). C'est ce qui
//! permet d'apparier les méthodes entre deux sorties et de désigner CELLE qui
//! diverge, avant de la lire ligne à ligne.
//!
//! ⚠️ `DefaultHasher` (SipHash à clés nulles) est stable pour une même version
//! de rustc et un même binaire, ce qui suffit à comparer deux exécutions
//! successives. **Ne pas persister ces valeurs ni les publier comme IOC.**

use crate::model::DexOrigin;
use crate::parser::dex_facade::{DexBin, DexClass, DexValue};
use crate::parser::source::Source;
use anyhow::{bail, Context, Result};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

/// Paramètres du désassemblage.
#[derive(Default)]
pub struct DisasmOptions {
    /// Motifs de sélection des classes. Comparaison par **sous-chaîne** sur le
    /// descripteur Dalvik, insensible à la casse — `services/g`,
    /// `Lcom/dy/services/g;` et `SERVICES/G` sélectionnent tous la même classe.
    /// Vide = toutes les classes (à éviter sur un DEX complet).
    pub patterns: Vec<String>,
    /// Normalisation appliquée aux descripteurs et aux chaînes AVANT affichage,
    /// sous la forme `(depuis, vers)`. Sert à comparer deux lots dont le
    /// namespace diffère (`com/duiyun` ↔ `com/dy`) sans que chaque ligne
    /// diverge pour cette seule raison. N'affecte QUE l'affichage.
    pub normalize: Vec<(String, String)>,
}

/// Une instruction désassemblée.
pub struct Insn {
    pub offset: u64,
    pub mnemonic: String,
    /// Opérandes brutes, telles que dex-bytecode les rend.
    pub operands: String,
    /// Opérande résolue contre les pools du DEX, quand il y en a une.
    pub resolved: Option<String>,
}

/// Une méthode désassemblée.
pub struct MethodDisasm {
    pub name: String,
    /// Full DEX descriptor, `(params)return`.
    pub descriptor: String,
    pub registers_size: u16,
    pub ins_size: u16,
    /// Empreinte d'opcodes, identique au calcul de `diff_dex.rs`.
    pub fingerprint: u64,
    pub insns: Vec<Insn>,
}

/// Valeur initiale d'un champ statique, lue dans l'`encoded_array` de
/// `static_values_off`, déjà rendue.
#[derive(Debug, Clone, PartialEq)]
pub struct StaticInit {
    pub name: String,
    pub typ: String,
    pub value: String,
}

/// Une classe désassemblée.
pub struct ClassDisasm {
    pub descriptor: String,
    /// DEX defining the class; `None` for the `--bundle` `.dasm`.
    pub dex: Option<String>,
    pub dex_sha256: Option<String>,
    /// Champs statiques qui ont une valeur initiale, ordre des `static_fields`.
    pub statics: Vec<StaticInit>,
    pub methods: Vec<MethodDisasm>,
    /// Méthodes sans `code_item` (abstraites, natives) — comptées, pas listées.
    pub codeless: usize,
}

pub struct DisasmReport {
    pub input: String,
    /// DEX files read, in read order.
    pub dexes: Vec<DexOrigin>,
    pub classes: Vec<ClassDisasm>,
    /// Classes lues en tout, avant filtre. Situe la sélection.
    pub scanned: usize,
}

/// Point d'entrée : accepte un APK ou un DEX brut, reconnu au contenu.
pub fn run(input: impl Into<Source>, opts: &DisasmOptions) -> Result<DisasmReport> {
    let input = input.into();
    let dexes = crate::parser::dex_inputs(&input)?;

    let mut report = DisasmReport {
        input: input.to_string(),
        dexes: Vec::new(),
        classes: Vec::new(),
        scanned: 0,
    };

    for dex in &dexes {
        let origin = dex.origin();
        DexBin::from_bytes(&dex.bytes, &dex.name)
            .and_then(|bin| collect_from_dex(bin, &origin, opts, &mut report))
            .with_context(|| format!("parse {}", dex.name))?;
        report.dexes.push(origin);
    }

    if report.classes.is_empty() {
        bail!(
            "aucune classe ne correspond à {:?} dans {} ({} classes lues) — le motif est \
             comparé au descripteur Dalvik, essaie `services/g` ou `Lcom/dy/`",
            opts.patterns,
            input,
            report.scanned
        );
    }
    Ok(report)
}

fn collect_from_dex(
    dex: DexBin,
    origin: &DexOrigin,
    opts: &DisasmOptions,
    out: &mut DisasmReport,
) -> Result<()> {
    for class in dex.classes() {
        let class = match class {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "skip unreadable class");
                continue;
            }
        };
        out.scanned += 1;

        let descriptor = class.descriptor.to_string();
        if !selected(&descriptor, &opts.patterns) {
            continue;
        }

        let mut methods = Vec::new();
        let mut codeless = 0usize;

        for method in &class.methods {
            let code = match &method.code {
                Some(c) => c,
                None => {
                    codeless += 1;
                    continue;
                }
            };

            let instructions = match dex_bytecode::decode_all(code.insns, 0) {
                Ok(i) => i,
                Err(e) => {
                    tracing::warn!(class = %descriptor, error = %e, "decode failed");
                    continue;
                }
            };

            // Empreinte : mnémoniques seuls, dans l'ordre. MÊME calcul que
            // diff_dex::collect_from_dex — toute divergence ici casserait la
            // comparabilité des deux sorties.
            let fingerprint = {
                let mut h = DefaultHasher::new();
                for ins in &instructions {
                    ins.mnemonic().hash(&mut h);
                }
                h.finish()
            };

            let insns = instructions
                .iter()
                .map(|ins| Insn {
                    offset: ins.offset as u64,
                    mnemonic: ins.mnemonic().to_string(),
                    operands: normalize(ins.operands(), &opts.normalize),
                    resolved: annotate(&dex, ins).map(|s| normalize(&s, &opts.normalize)),
                })
                .collect();

            methods.push(MethodDisasm {
                name: method.name.to_string(),
                descriptor: normalize(&crate::parser::dex::descriptor_of(method), &opts.normalize),
                registers_size: code.registers_size,
                ins_size: code.ins_size,
                fingerprint,
                insns,
            });
        }

        out.classes.push(ClassDisasm {
            descriptor: normalize(&descriptor, &opts.normalize),
            dex: Some(origin.dex.clone()),
            dex_sha256: Some(origin.dex_sha256.clone()),
            statics: static_inits(&dex, &class, &opts.normalize),
            methods,
            codeless,
        });
    }
    Ok(())
}

/// Champs statiques de `class` qui ont une valeur initiale. Un `encoded_array`
/// illisible est signalé et ne donne aucune ligne.
pub fn static_inits(
    dex: &DexBin,
    class: &DexClass<'_>,
    subs: &[(String, String)],
) -> Vec<StaticInit> {
    let fields = match dex.static_fields(class) {
        Ok(fields) => fields,
        Err(e) => {
            tracing::warn!(class = %class.descriptor, error = %e, "static_values illisibles");
            return Vec::new();
        }
    };
    fields
        .into_iter()
        .filter_map(|f| {
            let value = f.value?.normalized(subs);
            Some(StaticInit {
                name: normalize(&f.name, subs),
                typ: normalize(&f.typ, subs),
                value: render_value(&value),
            })
        })
        .collect()
}

/// Rendu d'une valeur d'`encoded_value` sur une ligne, défini dans [`legend`].
pub fn render_value(v: &DexValue) -> String {
    match v {
        DexValue::Byte(n) => n.to_string(),
        DexValue::Short(n) => n.to_string(),
        DexValue::Int(n) => n.to_string(),
        DexValue::Long(n) => format!("{n}L"),
        DexValue::Char(c) => match char::from_u32(u32::from(*c)) {
            Some(ch) if !ch.is_control() && ch != '\'' && ch != '\\' => format!("'{ch}'"),
            _ => format!("'\\u{c:04x}'"),
        },
        DexValue::Float(x) => format!("{x}f"),
        DexValue::Double(x) => format!("{x}d"),
        DexValue::Bool(b) => b.to_string(),
        DexValue::Null => "null".to_string(),
        DexValue::Str(s) => format!("\"{}\"", escape(s)),
        DexValue::Type(t) => format!("{t}.class"),
        DexValue::Field(f) => f.clone(),
        DexValue::Enum(e) => format!("enum {e}"),
        DexValue::Method(m) => m.clone(),
        DexValue::Array(vs) => {
            let items: Vec<String> = vs.iter().map(render_value).collect();
            format!("{{{}}}", items.join(", "))
        }
        DexValue::Opaque(what) => format!("<{what}>"),
    }
}

/// Ligne d'en-tête de classe pour une valeur initiale, partagée avec
/// `--decompile`.
pub fn render_static(s: &StaticInit) -> String {
    format!("static {} : {} = {}", s.name, s.typ, s.value)
}

/// Le descripteur correspond-il à l'un des motifs ? Vide = tout.
pub(crate) fn selected(descriptor: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return true;
    }
    let hay = descriptor.to_lowercase();
    patterns.iter().any(|p| hay.contains(&p.to_lowercase()))
}

/// Applique les substitutions d'affichage, dans l'ordre donné.
pub fn normalize(s: &str, subs: &[(String, String)]) -> String {
    let mut out = s.to_string();
    for (from, to) in subs {
        out = out.replace(from.as_str(), to.as_str());
    }
    out
}

/// Une opérande indexée, résolue contre les pools du DEX.
///
/// Structurée plutôt que rendue en texte : `diff_explain` a besoin de comparer
/// les composantes séparément (un champ dont seul le NOM change est du
/// remapping ProGuard ; un champ dont l'owner change est une vraie divergence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operand {
    /// Chaîne littérale (`const-string`).
    Str(String),
    /// Descripteur de type (`const-class`, `new-instance`, `check-cast`…).
    Type(String),
    /// Référence de méthode : owner, nom.
    Method(String, String),
    /// Référence de champ : owner, nom, type.
    Field(String, String, String),
}

impl Operand {
    /// Étiquette courte de la nature de l'opérande.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Str(_) => "chaîne",
            Self::Type(_) => "type",
            Self::Method(..) => "méthode",
            Self::Field(..) => "champ",
        }
    }

    /// Rendu lisible sur une ligne.
    pub fn render(&self) -> String {
        match self {
            Self::Str(s) => format!("\"{}\"", escape(s)),
            Self::Type(t) => t.clone(),
            Self::Method(owner, name) => format!("{owner}->{name}()"),
            Self::Field(owner, name, ty) => format!("{owner}->{name}:{ty}"),
        }
    }

    /// Applique les substitutions d'affichage à toutes les composantes.
    pub fn normalized(&self, subs: &[(String, String)]) -> Self {
        match self {
            Self::Str(s) => Self::Str(normalize(s, subs)),
            Self::Type(t) => Self::Type(normalize(t, subs)),
            Self::Method(o, n) => Self::Method(normalize(o, subs), normalize(n, subs)),
            Self::Field(o, n, t) => {
                Self::Field(normalize(o, subs), normalize(n, subs), normalize(t, subs))
            }
        }
    }
}

/// Résout l'opérande indexée d'une instruction contre les pools du DEX.
///
/// Un seul marqueur est traité par instruction : les formats Dalvik n'en portent
/// qu'un à la fois. L'ordre d'essai place `string@` en premier, cas le plus
/// fréquent et le plus informatif à la lecture.
///
/// ⚠️ **C'est le SEUL endroit du projet où les entrées de `method_ids` et de
/// `field_ids` sont traduites en opérande affichable.** Concentrer les appels
/// ici évite d'avoir à corriger la même subtilité en deux endroits.
pub fn resolve(dex: &DexBin, ins: &dex_bytecode::Instruction) -> Option<Operand> {
    if let Some(idx) = operand_index(ins, "string@") {
        return Some(Operand::Str(dex.string(idx as u32)?.to_string()));
    }

    if let Some(idx) = operand_index(ins, "method@") {
        let item = dex.method_item(idx as u32)?;
        return Some(Operand::Method(
            item.class.to_string(),
            item.name.to_string(),
        ));
    }

    if let Some(idx) = operand_index(ins, "field@") {
        let item = dex.field_item(idx as u32)?;
        return Some(Operand::Field(
            item.class.to_string(),
            item.name.to_string(),
            item.typ.to_string(),
        ));
    }

    if let Some(idx) = operand_index(ins, "type@") {
        return Some(Operand::Type(dex.typ(idx as u32)?.to_string()));
    }

    None
}

/// Rendu texte d'une opérande résolue, pour l'affichage du désassemblage.
fn annotate(dex: &DexBin, ins: &dex_bytecode::Instruction) -> Option<String> {
    resolve(dex, ins).map(|o| o.render())
}

/// Extrait l'entier d'un opérande textuel de la forme `<tag>N`.
/// Repris à l'identique de `dyn_entrypoints::operand_index` : dex-bytecode
/// formate les opérandes en texte, il n'y a pas d'accès structuré.
pub fn operand_index(ins: &dex_bytecode::Instruction, tag: &str) -> Option<u64> {
    let ops = ins.operands();
    let pos = ops.find(tag)? + tag.len();
    let digits: String = ops[pos..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// Neutralise les caractères qui casseraient l'alignement d'une ligne. Les
/// caractères non-ASCII sont CONSERVÉS : les chaînes de debug du corpus sont en
/// chinois et c'est précisément ce qu'on veut voir.
pub fn escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
        .replace('"', "\\\"")
}

/// Text rendering, one instruction per line. Built to be fed to `diff`: no
/// timestamp, stable order, DEX hashes in the header only.
pub fn render(r: &DisasmReport) -> String {
    let mut s = String::new();
    for d in &r.dexes {
        s.push_str(&format!("; dex {} {}\n", d.dex, d.dex_sha256));
    }
    if !r.dexes.is_empty() {
        s.push('\n');
    }
    for c in &r.classes {
        match &c.dex {
            Some(dex) => s.push_str(&format!("== {} ==  [{dex}]\n", c.descriptor)),
            None => s.push_str(&format!("== {} ==\n", c.descriptor)),
        }
        if c.codeless > 0 {
            s.push_str(&format!(
                "   ({} méthode(s) sans code : abstraite ou native)\n",
                c.codeless
            ));
        }
        for st in &c.statics {
            s.push_str(&format!("   {}\n", render_static(st)));
        }
        for m in &c.methods {
            s.push_str(&format!(
                "\n  {}{}   regs={} ins={}  fp={:016x}  {} insn\n",
                m.name,
                m.descriptor,
                m.registers_size,
                m.ins_size,
                m.fingerprint,
                m.insns.len()
            ));
            for i in &m.insns {
                let mut line = format!("    {:04x}  {:<24} {}", i.offset, i.mnemonic, i.operands);
                if let Some(res) = &i.resolved {
                    // Colonne de résolution alignée, pour que `diff` reste lisible.
                    let pad = 60usize.saturating_sub(line.chars().count());
                    line.push_str(&" ".repeat(pad));
                    line.push_str(&format!("; {res}"));
                }
                s.push_str(&line);
                s.push('\n');
            }
        }
        s.push('\n');
    }
    s
}

/// Légende (`--disasm --legend`).
pub fn legend() -> String {
    "\
== Désassemblage (--disasm) — légende ==

CE QUE C'EST : un désassembleur Dalvik. Une instruction par ligne, avec les
opérandes indexées résolues contre les pools du DEX.

CE QUE CE N'EST PAS : un décompilateur. Pas de reconstruction de boucles, de
try/catch, de switch, ni d'inférence de types. Pour du Java : JADX.

Sélection :
  --disasm <MOTIF>       Sous-chaîne comparée au descripteur Dalvik, insensible
                         à la casse. Répétable. Ex. `services/g`, `Lcom/dy/`.
                         Sans motif : toutes les classes du DEX.
  --disasm-normalize A=B Remplace A par B dans les descripteurs et les chaînes
                         AVANT affichage. Répétable. Sert à comparer deux lots
                         de namespaces différents :
                           --disasm-normalize com/duiyun=com/dy
                         N'affecte QUE l'affichage, jamais l'empreinte.
                         Never applied to DEX names or SHA-256 values.

Output header:
  `; dex <name> <sha256>`, one line per DEX read, in read order, then one
  blank line.
    <name>    Archive entry name, verbatim (`classes2.dex`, `/` not
              flattened), or path of the raw DEX given as argument. For an
              XAPK the DEX comes from the base APK: <name> is the entry name
              inside that base, not inside the container.
    <sha256>  Full SHA-256 of the DEX bytes (64 lowercase hex).
  Read order is archive entry order, which is not necessarily ART load order
  (classes.dex, classes2.dex…). A class defined in two DEX files is printed
  twice, once under each.

Colonnes d'une ligne d'instruction :
  offset      Offset en unités de code, hexadécimal.
  mnémonique  Opcode Dalvik.
  opérandes   Brutes, telles que dex-bytecode les rend (vN, tag@index).
  ; ...       Opérande résolue : chaîne littérale, Type, Owner->methode(),
              ou Owner->champ:Type. Un seul marqueur par instruction.

En-tête de classe :
  `== <descripteur> ==  [<dex name>]` — <dex name> is one of the <name>
  values of the output header, without hash: between two builds, only the
  output header changes.
  Puis le nombre de méthodes sans code s'il y en a, puis
  une ligne par champ statique doté d'une valeur initiale :
    static <nom> : <type> = <valeur>
  Valeur lue dans l'encoded_array de static_values_off du class_def_item, apparié
  aux static_fields du class_data_item par position : c'est là que vit un `static
  final String` initialisé par une constante de compilation, qu'AUCUNE instruction
  n'écrit (pas de <clinit>) — invisible aux lignes d'instruction, endpoints C2
  compris. Tous les champs couverts par le tableau sortent, final ou non ; un champ
  au-delà de la fin du tableau n'a pas de ligne (sa valeur est le zéro du type).
  Rendu de <valeur> :
    \"…\"            String, échappée comme la colonne de résolution (\\n, \\t, \\\", \\\\).
    123  123L      byte, short, int ; long suffixé L.
    1.5f  1.5d     float, double : texte décimal exact suivi de f ou d (NaNf, inff,
                   -infd pour les valeurs spéciales).
    'a'  '\\u000a'  char ; \\uXXXX pour un contrôle, ' ou \\.
    true  false    boolean.
    null           null.
    Lx/Y;.class    type (descripteur).
    enum Lowner;->NOM:Ltype;     constante d'enum.
    Lowner;->nom:Ltype;          champ.
    Lowner;->nom                 méthode.
    {a, b, …}      tableau, éléments rendus de même.
    <annotation> <method-type> <method-handle>
                   forme abrégée : la charge utile n'est pas décodée.
    <string?> <type?> <field?> <enum?> <method?>
                   index de pool non résolu.
  --disasm-normalize s'applique aussi au nom, au type et à la valeur.

En-tête de méthode :
  <name><descriptor>
              Method name and exact DEX descriptor (proto_id:
              `(params)return`, full Dalvik type descriptors), no separator:
              `a(JLandroid/content/Context;)V`. Together with the class
              descriptor and the header's <name>/<sha256>, this is a method
              anchor as is — except under --disasm-normalize, which rewrites
              descriptors.
  regs / ins  registers_size et ins_size du code_item.
  fp          Empreinte d'opcodes — hachage des MNÉMONIQUES SEULS, calcul
              identique à --diff-dex. Deux méthodes de même fp ont la même
              structure, MAIS peuvent différer par leurs chaînes et leurs
              cibles d'appel : c'est l'angle mort du diff, et c'est pourquoi la
              colonne de résolution existe.
              ⚠️ Valeur non stable entre versions de rustc — comparer deux
              sorties du MÊME binaire, ne jamais la publier comme IOC.

Usage typique — lire la classe que --diff-dex a désignée comme divergente :
  drakkar <A> --disasm services/g > /tmp/a.txt
  drakkar <B> --disasm services/g --disasm-normalize com/duiyun=com/dy > /tmp/b.txt
  diff /tmp/a.txt /tmp/b.txt
Les fp identiques disent quelles méthodes ont la même structure ; le diff des
lignes dit ce qui change vraiment.\
"
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_matching_is_case_insensitive_substring() {
        let pats = vec!["services/g".to_string()];
        assert!(selected("Lcom/dy/services/g;", &pats));
        assert!(selected("Lcom/duiyun/SERVICES/G;", &pats));
        assert!(!selected("Lcom/dy/services/h;", &pats));
        // Sans motif : tout passe.
        assert!(selected("Lanything;", &[]));
    }

    #[test]
    fn normalize_applies_in_order() {
        let subs = vec![("com/duiyun".to_string(), "com/dy".to_string())];
        assert_eq!(
            normalize("Lcom/duiyun/services/g;", &subs),
            "Lcom/dy/services/g;"
        );
        assert_eq!(normalize("rien à voir", &subs), "rien à voir");
    }

    #[test]
    fn escape_keeps_non_ascii() {
        // Les chaînes de debug du corpus sont en chinois : elles doivent passer.
        assert_eq!(escape("三星浏览器\n"), "三星浏览器\\n");
    }

    #[test]
    fn static_values_render_on_one_line() {
        let cases = [
            (DexValue::Str("a\"b\n".into()), "\"a\\\"b\\n\""),
            (DexValue::Int(-7), "-7"),
            (DexValue::Long(1 << 40), "1099511627776L"),
            (DexValue::Bool(true), "true"),
            (DexValue::Char(u16::from(b'x')), "'x'"),
            (DexValue::Char(10), "'\\u000a'"),
            (DexValue::Float(1.5), "1.5f"),
            (DexValue::Double(f64::NAN), "NaNd"),
            (DexValue::Null, "null"),
            (DexValue::Type("Lx/Y;".into()), "Lx/Y;.class"),
            (
                DexValue::Enum("Lx/E;->A:Lx/E;".into()),
                "enum Lx/E;->A:Lx/E;",
            ),
            (
                DexValue::Array(vec![DexValue::Int(1), DexValue::Str("z".into())]),
                "{1, \"z\"}",
            ),
            (DexValue::Opaque("annotation"), "<annotation>"),
        ];
        for (value, want) in cases {
            assert_eq!(render_value(&value), want);
        }
    }

    fn classes_dex() -> DexOrigin {
        DexOrigin {
            dex: "classes.dex".into(),
            dex_sha256: "a".repeat(64),
        }
    }

    #[test]
    fn static_values_sit_under_the_class_header() {
        let report = DisasmReport {
            input: String::new(),
            dexes: vec![classes_dex()],
            classes: vec![ClassDisasm {
                descriptor: "Lalxu/taw/ce/dw6cyh;".into(),
                dex: Some("classes.dex".into()),
                dex_sha256: Some("a".repeat(64)),
                statics: vec![StaticInit {
                    name: "a".into(),
                    typ: "Ljava/lang/String;".into(),
                    value: render_value(&DexValue::Str("93hjbo029kfjsv79emkcxsfqu80kr5wb".into())),
                }],
                methods: Vec::new(),
                codeless: 0,
            }],
            scanned: 1,
        };
        let text = render(&report);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], format!("; dex classes.dex {}", "a".repeat(64)));
        assert_eq!(lines[1], "");
        assert_eq!(lines[2], "== Lalxu/taw/ce/dw6cyh; ==  [classes.dex]");
        assert_eq!(
            lines[3],
            "   static a : Ljava/lang/String; = \"93hjbo029kfjsv79emkcxsfqu80kr5wb\""
        );
    }

    #[test]
    fn method_line_carries_the_full_dex_descriptor() {
        let report = DisasmReport {
            input: String::new(),
            dexes: vec![classes_dex()],
            classes: vec![ClassDisasm {
                descriptor: "Lcom/x/R;".into(),
                dex: Some("classes.dex".into()),
                dex_sha256: Some("a".repeat(64)),
                statics: Vec::new(),
                methods: vec![MethodDisasm {
                    name: "a".into(),
                    descriptor: "(JLandroid/content/Context;)V".into(),
                    registers_size: 3,
                    ins_size: 3,
                    fingerprint: 0,
                    insns: Vec::new(),
                }],
                codeless: 0,
            }],
            scanned: 1,
        };
        let text = render(&report);
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with("; dex classes.dex "), "{}", lines[0]);
        assert_eq!(lines[2], "== Lcom/x/R; ==  [classes.dex]");
        assert!(
            lines[4].starts_with("  a(JLandroid/content/Context;)V   regs=3 ins=3  fp="),
            "{}",
            lines[4]
        );
    }
}
