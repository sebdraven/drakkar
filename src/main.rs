use anyhow::{bail, Context, Result};
use clap::{Parser, ValueEnum};
use drakkar::{bulk, callgraph, enrich, export, parser, rules::Engine};
use std::path::PathBuf;

/// Rendu des sorties d'inventaire (`--manifest`, `--cert`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Format {
    /// Tableau lisible, sur stdout. Rien d'autre n'est émis. Mode single.
    Text,
    /// Single : JSON seul sur stdout, pipeable vers `jq`.
    /// Bulk : un fichier `<stem>.<kind>.json` par APK dans --out.
    Json,
    /// Single : tableau sur stdout + JSON dans `--json-out` (requis).
    Both,
    /// Bulk uniquement : un seul CSV pour tout le lot dans --out, une ligne par
    /// échantillon. Vue de synthèse — les structures imbriquées sont réduites à
    /// des compteurs.
    Csv,
}

impl Format {
    fn wants_text(self) -> bool {
        matches!(self, Format::Text | Format::Both)
    }
    fn wants_json(self) -> bool {
        matches!(self, Format::Json | Format::Both)
    }
    /// Traduction vers la forme de sortie du mode bulk : seul `csv` s'y
    /// distingue, tout le reste produit un fichier JSON par APK.
    fn to_bulk(self) -> bulk::BulkFormat {
        match self {
            Format::Csv => bulk::BulkFormat::Csv,
            _ => bulk::BulkFormat::Json,
        }
    }
}

/// `--native-roots`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum NativeRoots {
    /// Toutes les fonctions exportées, runtime C/C++ exclu.
    Exports,
}

/// `--callgraph-direction`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum CallgraphDirection {
    /// Appelants seulement (distances négatives).
    Callers,
    /// Appelés seulement (distances positives).
    Callees,
    /// Les deux.
    Both,
}

impl CallgraphDirection {
    fn to_slice(self) -> drakkar::cfg::SliceDirection {
        match self {
            CallgraphDirection::Callers => drakkar::cfg::SliceDirection::Callers,
            CallgraphDirection::Callees => drakkar::cfg::SliceDirection::Callees,
            CallgraphDirection::Both => drakkar::cfg::SliceDirection::Both,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "drakkar",
    version,
    about = "MITRE ATT&CK for Mobile detection on APKs"
)]
struct Cli {
    /// APK à analyser (mode single). Omettre si --bulk est utilisé.
    apk: Option<PathBuf>,

    /// Mode bulk : analyse tous les .apk d'un répertoire (un <stem>.json par APK).
    #[arg(long, value_name = "DIR", conflicts_with = "apk")]
    bulk: Option<PathBuf>,

    /// Répertoire de sortie en mode bulk. La valeur `-` écrit tout sur stdout
    /// au lieu de créer des fichiers.
    #[arg(long, value_name = "DIR", default_value = "./reports")]
    out: PathBuf,

    /// Parcours récursif des sous-répertoires (mode bulk).
    #[arg(long)]
    recursive: bool,

    /// Ré-analyse même si le JSON de sortie existe déjà (mode bulk). Avec
    /// --bundle : remplace le répertoire OUT/<sha256> existant ; une archive
    /// OUT/<sha256>.bundle.zip existante est remplacée avec --archive,
    /// supprimée sans.
    #[arg(long)]
    overwrite: bool,

    /// Threads rayon en mode bulk et --bundle (0 = auto, tous les cœurs).
    #[arg(short = 'j', long, default_value_t = 0)]
    jobs: usize,

    /// Répertoire de règles à utiliser à la place du cache auto-généré (override).
    #[arg(short, long)]
    rules: Option<PathBuf>,

    /// Force le re-téléchargement du catalogue MITRE et la régénération du cache.
    #[arg(long)]
    refresh: bool,

    /// Export du CFG en NetworkX node-link JSON (mode single uniquement).
    #[arg(long)]
    export_graph: Option<PathBuf>,

    /// Audit d'architecture native seul (ABI/bits/machine des .so) puis sort,
    /// sans exécuter le pipeline complet ni charger le catalogue (mode single).
    #[arg(long)]
    native_arch: bool,

    /// Analyse statique de TOUS les ELF de l'APK (lib/, assets/, res/raw/,
    /// ailleurs), reconnus au contenu : sections, segments, imports classés,
    /// chaînes, exports Java_*, tables JNINativeMethod reconstruites à travers
    /// les relocations relatives, puis liaison avec les méthodes `native` du DEX.
    /// Un ELF passé directement (reconnu à son magic) est analysé seul ; voir
    /// --native-dex. Aucune exécution ; désassemblage seulement avec
    /// --native-disasm. Texte par défaut, --format json|both disponible ;
    /// --native --legend définit chaque champ. Mode single.
    #[arg(long, conflicts_with = "native_arch")]
    native: bool,

    /// (--native) Désassemble statiquement, dans chaque ELF, les fonctions liées
    /// au DEX, JNI_OnLoad / JNI_OnUnload, DT_INIT, DT_INIT_ARRAY et e_entry, et
    /// décode leurs appels JNIEnv, imports appelés, chaînes référencées et appels
    /// système. Rien n'est exécuté ni émulé.
    #[arg(long)]
    native_disasm: bool,

    /// (--native) APK ou DEX brut dont les méthodes `native` sont liées aux ELF.
    /// Répétable. Sur un ELF brut, sans lui, la liaison est vide ; sur un APK, il
    /// s'ajoute au DEX de l'APK, toujours lu.
    #[arg(long, value_name = "APK|DEX")]
    native_dex: Vec<PathBuf>,

    /// (--native-disasm) Liste les instructions de `<elf|*>@<adresse>` (fonction
    /// désassemblée) ou `<elf|*>@<début>-<fin>` (fin exclue), adresses en
    /// hexadécimal. Répétable.
    #[arg(long, value_name = "SPEC")]
    native_listing: Vec<String>,

    /// (--native) Propagation symbolique de valeurs dans la fonction AArch64
    /// `<elf|*>@<début>` (hexadécimal), chemin par chemin, sans solveur : d'où
    /// vient la valeur lue ou écrite par chaque --native-symex-watch. Répétable.
    /// Indépendant de --native-disasm (--native --legend, section SYMEX).
    #[arg(long, value_name = "SPEC")]
    native_symex: Vec<String>,

    /// (--native-symex) Instructions observées, adresses hexadécimales séparées
    /// par des virgules. Obligatoire.
    #[arg(long, value_name = "ADRESSES", value_delimiter = ',')]
    native_symex_watch: Vec<String>,

    /// (--native-symex) Démarre à cette adresse de la fonction (branche d'une
    /// table de saut), avec l'état initial de son début. Une seule
    /// --native-symex.
    #[arg(long, value_name = "ADRESSE")]
    native_symex_entry: Option<String>,

    /// (--native-symex) Profondeur des appels directs suivis. Défaut 0, max 4.
    #[arg(long, value_name = "N")]
    native_symex_depth: Option<u8>,

    /// (--native-symex) Budget d'instructions par chemin. Défaut 20000.
    #[arg(long, value_name = "N")]
    native_symex_max_insns: Option<usize>,

    /// (--native-symex) Budget de chemins par fonction. Défaut 256.
    #[arg(long, value_name = "N")]
    native_symex_max_paths: Option<usize>,

    /// (--native-symex) Taille maximale, en octets, d'un morceau externalisé
    /// suivi hors profondeur. Défaut 64 ; 0 désactive.
    #[arg(long, value_name = "OCTETS")]
    native_symex_fragment_max: Option<u64>,

    /// (--native-symex) Chemins frères qu'un appel suivi depuis la fonction
    /// analysée peut ouvrir, tous niveaux confondus. Défaut 2 ; 0 : aucun.
    #[arg(long, value_name = "N")]
    native_symex_callee_forks: Option<usize>,

    /// (--native-symex) Relances au plus du raffinement, qui suit les appels
    /// sautés susceptibles d'écrire ce qu'un watch lit. Défaut 4 ; 0 désactive.
    #[arg(long, value_name = "N")]
    native_symex_refine: Option<usize>,

    /// (--native-symex) Appels suivis quelle que soit la profondeur, adresses
    /// hexadécimales du bl (ou du b) séparées par des virgules.
    #[arg(long, value_name = "ADRESSES", value_delimiter = ',')]
    native_symex_follow: Vec<String>,

    /// (--native-symex) Ni élagage ni ordre par distance aux watches.
    #[arg(long)]
    native_symex_undirected: bool,

    /// (--native-symex) Octets de la mémoire symbolique lus à un watch, avant
    /// l'instruction : `<watch>:<registre>+<décalage>:<longueur>` (x0..x30 ou
    /// sp ; longueur 1 à 64), séparés par des virgules.
    #[arg(long, value_name = "LECTURES", value_delimiter = ',')]
    native_symex_peek: Vec<String>,

    /// (--native) Références vers des adresses d'un ELF AArch64, sans exécution :
    /// fonction contenante, branchements directs, adresses formées ou lues par le
    /// code, mots de données. `<elf|*>@<adresse>[,<adresse>...]`, de 1 à 64
    /// adresses hexadécimales. Répétable (--native --legend, section XREFS).
    #[arg(long, value_name = "SPEC")]
    native_xrefs: Vec<String>,

    /// (--native-xrefs) Références rendues au plus par liste et par adresse ; les
    /// totaux restent exacts. Défaut 2000.
    #[arg(long, value_name = "N")]
    native_xrefs_max: Option<usize>,

    /// (--native) Mots de 8 octets lus à des adresses d'un ELF AArch64,
    /// relocations relatives appliquées, sans exécution : code, données, texte
    /// ou entier. `<elf|*>@<adresse>:<nombre>[,<adresse>:<nombre>...]`, adresse
    /// hexadécimale alignée sur 8, de 1 à 512 mots, de 1 à 64 plages. Répétable
    /// (--native --legend, section WORDS).
    #[arg(long, value_name = "SPEC")]
    native_words: Vec<String>,

    /// (--native) Tables de méthodes Rust d'un ELF AArch64, reconnues à leur
    /// forme, sans exécution : `<elf|*>` (--native --legend, section VTABLES).
    #[arg(long, value_name = "ELF")]
    native_vtables: Option<String>,

    /// (--native-vtables) Ne garder que les tables dont le destructeur ou une
    /// méthode vaut l'une de ces adresses hexadécimales (1 à 64).
    #[arg(long, value_name = "ADRESSES", value_delimiter = ',')]
    native_vtables_fn: Vec<String>,

    /// (--native-vtables) Ne garder que les tables qui ont une méthode à ce
    /// décalage (0x hexadécimal ou décimal, multiple de 8, au moins 0x18).
    #[arg(long, value_name = "DÉCALAGE")]
    native_vtables_slot: Option<String>,

    /// (--native-vtables) Ne garder que les tables de cette taille (0x
    /// hexadécimal ou décimal).
    #[arg(long, value_name = "N")]
    native_vtables_size: Option<String>,

    /// (--native-vtables) Ne garder que les tables qui commencent à l'une de
    /// ces adresses hexadécimales (1 à 64).
    #[arg(long, value_name = "ADRESSES", value_delimiter = ',')]
    native_vtables_at: Vec<String>,

    /// (--native-vtables) Tables rendues au plus par ELF ; les totaux restent
    /// exacts. Défaut 500.
    #[arg(long, value_name = "N")]
    native_vtables_max: Option<usize>,

    /// (--native-vtables) Instructions et mots de données qui portent
    /// l'adresse de chaque table rendue.
    #[arg(long)]
    native_vtables_refs: bool,

    /// (--native) Par fonction d'un ELF AArch64, les chaînes qu'elle
    /// référence et une étiquette tirée d'elles, sans exécution : `<elf|*>`
    /// (--native --legend, section LABELS).
    #[arg(long, value_name = "ELF")]
    native_labels: Option<String>,

    /// (--native-labels) Ne garder que les fonctions qui contiennent l'une de
    /// ces adresses hexadécimales (1 à 64).
    #[arg(long, value_name = "ADRESSES", value_delimiter = ',')]
    native_labels_fn: Vec<String>,

    /// (--native-labels) Ne garder que les fonctions dont une chaîne contient
    /// l'un de ces motifs, casse ignorée.
    #[arg(long, value_name = "MOTIFS", value_delimiter = ',')]
    native_labels_match: Vec<String>,

    /// (--native-labels) Fonctions rendues au plus par ELF ; les totaux
    /// restent exacts. Défaut 2000.
    #[arg(long, value_name = "N")]
    native_labels_max: Option<usize>,

    /// (--native-labels) Chaînes rendues au plus par fonction ; les totaux
    /// restent exacts. Défaut 50.
    #[arg(long, value_name = "N")]
    native_labels_strings_max: Option<usize>,

    /// (--native-labels) Les chaînes d'un fragment appelé par plus de N
    /// fonctions sont partagées : hors étiquette et hors filtre. Défaut 8.
    #[arg(long, value_name = "N")]
    native_labels_fragment_fanout: Option<usize>,

    /// (--native) Instructions qui accèdent à un champ de structure par son
    /// décalage, ou en forment l'adresse, dans tout le code d'un ELF AArch64,
    /// sans exécution : `<elf|*>` (--native --legend, section FIND).
    #[arg(long, value_name = "ELF")]
    native_find: Option<String>,

    /// (--native-find) Obligatoire. Décalages hexadécimaux, préfixe 0x
    /// facultatif, signe - admis (1 à 16) ; un négatif s'écrit avec `=`.
    #[arg(
        long,
        value_name = "DÉCALAGES",
        value_delimiter = ',',
        allow_hyphen_values = true
    )]
    native_find_off: Vec<String>,

    /// (--native-find) Sous-ensemble de load, store, addr. Défaut les trois.
    #[arg(long, value_name = "ACCÈS", value_delimiter = ',')]
    native_find_access: Vec<String>,

    /// (--native-find) Largeurs d'accès en octets parmi 1, 2, 4, 8, 16 ; sans
    /// effet sur addr. Défaut toutes.
    #[arg(long, value_name = "OCTETS", value_delimiter = ',')]
    native_find_size: Vec<String>,

    /// (--native-find) Registre de base : any, sp ou nosp. Défaut nosp.
    #[arg(long, value_name = "BASE")]
    native_find_base: Option<String>,

    /// (--native-find) Ne garder que les fonctions qui contiennent l'une de
    /// ces adresses hexadécimales (1 à 64).
    #[arg(long, value_name = "ADRESSES", value_delimiter = ',')]
    native_find_in: Vec<String>,

    /// (--native-find) Instructions rendues au plus par ELF ; les totaux
    /// restent exacts. Défaut 2000.
    #[arg(long, value_name = "N")]
    native_find_max: Option<usize>,

    /// (--native) D'où vient une valeur : remontée du graphe de flot de la
    /// fonction AArch64 `<elf|*>@<début>` (hexadécimal) depuis chaque
    /// --native-slice-at, sur tous les chemins, sans exécution (--native
    /// --legend, section SLICE).
    #[arg(long, value_name = "SPEC")]
    native_slice: Option<String>,

    /// (--native-slice) Obligatoire. Requêtes `<adresse>:<emplacement>` (1 à
    /// 16) : registre (x8) ou `<registre>+<décalage>:<longueur>` (x0+0x5a9:1),
    /// lu juste avant l'instruction à cette adresse.
    #[arg(long, value_name = "REQUÊTES", value_delimiter = ',')]
    native_slice_at: Vec<String>,

    /// (--native-slice) Niveaux de fonctions appelées suivies. Défaut 1, max 4.
    #[arg(long, value_name = "N")]
    native_slice_depth: Option<u8>,

    /// (--native-slice) Appels suivis quelle que soit la profondeur, adresses
    /// hexadécimales du bl (ou du b) séparées par des virgules.
    #[arg(long, value_name = "ADRESSES", value_delimiter = ',')]
    native_slice_follow: Vec<String>,

    /// (--native-slice) Budget d'itérations du point fixe par requête. Défaut
    /// 200000.
    #[arg(long, value_name = "N")]
    native_slice_max_steps: Option<usize>,

    /// (--native-slice) Sources rendues au plus par requête ; sources_total
    /// reste exact. Défaut 200.
    #[arg(long, value_name = "N")]
    native_slice_max_sources: Option<usize>,

    /// (--native-slice) Registers x0..x7 (1 to 4) whose pointed memory at the
    /// function entry persists from one call to the next, such as the state
    /// of an async task: a zone based on one of them is also searched from
    /// each write of the function that covers it (--native --legend, SLICE).
    #[arg(long, value_name = "REGISTERS", value_delimiter = ',')]
    native_slice_state: Vec<String>,

    /// (--native) Graphe des fonctions d'un ELF AArch64, arêtes d'appel direct
    /// et de fabrication de tables de méthodes Rust, sans exécution : `<elf|*>`,
    /// avec au moins une requête (--native --legend, section ASYNC_GRAPH).
    #[arg(long, value_name = "ELF")]
    native_async_graph: Option<String>,

    /// (--native-async-graph) Descendants des fonctions qui contiennent ces
    /// adresses hexadécimales (1 à 64).
    #[arg(long, value_name = "ADRESSES", value_delimiter = ',')]
    native_async_from: Vec<String>,

    /// (--native-async-graph) Ascendants des fonctions qui contiennent ces
    /// adresses hexadécimales (1 à 64).
    #[arg(long, value_name = "ADRESSES", value_delimiter = ',')]
    native_async_to: Vec<String>,

    /// (--native-async-graph) Plus courts chemins `<a>:<b>` de la fonction qui
    /// contient a à celle qui contient b, au plus 16 par couple.
    #[arg(long, value_name = "COUPLES", value_delimiter = ',')]
    native_async_path: Vec<String>,

    /// (--native-async-graph) Profondeur maximale pour from et to (défaut 4),
    /// longueur maximale d'un chemin pour path (défaut 12) ; max 12.
    #[arg(long, value_name = "N")]
    native_async_depth: Option<u8>,

    /// (--native-async-graph) Nœuds rendus au plus par requête ; les totaux
    /// restent exacts. Défaut 500.
    #[arg(long, value_name = "N")]
    native_async_max: Option<usize>,

    /// (--native-async-graph) Sous-ensemble de call, makes. Défaut les deux.
    #[arg(long, value_name = "SORTES", value_delimiter = ',')]
    native_async_kinds: Vec<String>,

    /// (--native) Par fonction d'un ELF AArch64, les noms de champs que
    /// référence un désérialiseur (serde, prost), sans exécution : `<elf|*>`
    /// (--native --legend, section FIELDS).
    #[arg(long, value_name = "ELF")]
    native_fields: Option<String>,

    /// (--native-fields) Seulement les fonctions qui contiennent l'une de ces
    /// adresses hexadécimales (1 à 64), candidates ou non.
    #[arg(long, value_name = "ADRESSES", value_delimiter = ',')]
    native_fields_fn: Vec<String>,

    /// (--native-fields) Seulement les fonctions qui référencent l'un de ces
    /// noms exacts, casse comprise.
    #[arg(long, value_name = "NOMS", value_delimiter = ',')]
    native_fields_name: Vec<String>,

    /// (--native-fields) Noms candidats distincts au moins d'un désérialiseur
    /// candidat. Défaut 3.
    #[arg(long, value_name = "N")]
    native_fields_min: Option<usize>,

    /// (--native-fields) Un nom rattaché par un fragment appelé par plus de N
    /// fonctions n'est ni compté ni rendu. Défaut 8.
    #[arg(long, value_name = "N")]
    native_fields_fragment_fanout: Option<usize>,

    /// (--native-fields) Fonctions rendues au plus par ELF ; les totaux
    /// restent exacts. Défaut 1000.
    #[arg(long, value_name = "N")]
    native_fields_max: Option<usize>,

    /// (--native) Indirect calls (blr, br) of an AArch64 ELF whose target was
    /// loaded from a method-table slot, without execution: `<elf|*>`, with
    /// --native-vcalls-slot (--native --legend, section VCALLS).
    #[arg(long, value_name = "ELF")]
    native_vcalls: Option<String>,

    /// (--native-vcalls) Mandatory. Hexadecimal offsets, 0x prefix optional,
    /// - sign allowed (1 to 16); a negative one is written with `=`.
    #[arg(
        long,
        value_name = "OFFSETS",
        value_delimiter = ',',
        allow_hyphen_values = true
    )]
    native_vcalls_slot: Vec<String>,

    /// (--native-vcalls) Keep only the functions that hold one of these
    /// hexadecimal addresses (1 to 64).
    #[arg(long, value_name = "ADDRESSES", value_delimiter = ',')]
    native_vcalls_in: Vec<String>,

    /// (--native-vcalls) Matches rendered at most per ELF; totals stay exact.
    /// Default 2000.
    #[arg(long, value_name = "N")]
    native_vcalls_max: Option<usize>,

    /// (--native-vcalls) Matches loaded in a fragment called by more than N
    /// functions are shared. Default 8.
    #[arg(long, value_name = "N")]
    native_vcalls_fragment_fanout: Option<usize>,

    /// (--native-disasm) Racine de désassemblage en plus des points d'entrée
    /// JNI : nom d'un symbole défini, ou adresse `0x…` (ARM 32 bits : bit 0 =
    /// Thumb ; `t:` ou `a:` force le mode). Répétable. Introuvable : WARN.
    #[arg(long, value_name = "SPEC")]
    native_root: Vec<String>,

    /// (--native-disasm) `exports` : enracine aussi chaque fonction exportée,
    /// runtime C/C++ exclu (--native --legend).
    #[arg(long, value_enum, value_name = "exports")]
    native_roots: Option<NativeRoots>,

    /// (--native-disasm) Index des chaînes en lecture seule et des instructions
    /// qui forment leur adresse, par balayage linéaire du code. Heuristique
    /// (--native --legend).
    #[arg(long)]
    native_string_index: bool,

    /// (--native-disasm) Profondeur des fonctions internes suivies depuis les
    /// points d'entrée : 0 = points d'entrée seuls. Défaut 1.
    #[arg(long, value_name = "N")]
    disasm_depth: Option<u8>,

    /// (--native-disasm) Plafond d'instructions par fonction ; atteint, la
    /// fonction est marquée truncated. Défaut 4000.
    #[arg(long, value_name = "N")]
    disasm_max_insns: Option<usize>,

    /// (--native-disasm) Instructions dans la sortie texte. Le JSON les porte
    /// toujours.
    #[arg(long)]
    disasm_full: bool,

    /// Chaînes de chaque ELF de l'APK, du XAPK (base et splits ABI) ou d'un ELF
    /// brut reconnu à son magic, avec la manière dont leur borne a été trouvée :
    /// octet nul, couple {ptr, len} Rust relogé, longueur immédiate du code
    /// AArch64, ou bloc heuristique. Sans motif : toutes les chaînes ; avec un ou
    /// plusieurs motifs (répéter l'option) : celles qui en contiennent un,
    /// comparaison INSENSIBLE À LA CASSE. Constantes cryptographiques reconnues
    /// au contenu. JSON écrit en flux dans --json-out, requis. Mode single ;
    /// --native-strings --legend définit chaque champ.
    #[arg(
        long,
        value_name = "MOTIF",
        num_args = 0..,
        conflicts_with_all = ["native", "native_arch", "dart_snapshot", "strings"]
    )]
    native_strings: Option<Vec<String>>,

    /// (--native-strings) Longueur minimale d'une chaîne, en caractères. Défaut 4.
    #[arg(long, value_name = "N")]
    min_length: Option<usize>,

    /// (--native-strings) Restreint l'analyse à un ELF : chemin d'entrée
    /// (`lib/arm64-v8a/libfoo.so`), `<split>!<entrée>` pour un split, nom du
    /// fichier pour un ELF brut.
    #[arg(long, value_name = "CHEMIN")]
    elf: Option<String>,

    /// (--native-strings) Pour chaque chaîne et constante, les instructions
    /// AArch64 qui forment son adresse et la fonction qui les porte, sur tout
    /// le code.
    #[arg(long)]
    xrefs: bool,

    /// (--native-strings) Crates Rust nommées par les chemins de source des
    /// chaînes, et bannières des bibliothèques C liées statiquement.
    #[arg(long)]
    crates: bool,

    /// Instantané Dart AOT des applications Flutter : localise les quatre blobs
    /// `_kDart*Snapshot*` de chaque lib/*/libapp.so (par .dynsym, à défaut par
    /// balayage du magic), lit l'en-tête des blobs de données (version_hash,
    /// kind, features) qui les découpe en partie sérialisée et image de données,
    /// puis énumère HEURISTIQUEMENT les chaînes de chaque image de données pour
    /// les versions connues ou calibrées seulement. Un ELF passé directement
    /// (reconnu à son magic) est lu seul. Rien n'est extrait. Texte par défaut,
    /// --format json|both disponible ; --dart-snapshot --legend définit chaque
    /// champ. Mode single.
    #[arg(long, conflicts_with_all = ["native", "native_arch"])]
    dart_snapshot: bool,

    /// (--dart-snapshot) Aperçu : ne rend que les N premières chaînes dans
    /// strings.entries ; truncated vaut alors true, accepted reste le compte
    /// réel. 0 = toutes. Défaut 0 : toutes les chaînes sont rendues.
    #[arg(long, value_name = "N")]
    dart_max_rows: Option<usize>,

    /// (--dart-snapshot) Témoin de calibration : texte d'une chaîne attendue en
    /// clair dans l'image de données. Répétable ; trois témoins au moins
    /// (--dart-snapshot --legend).
    #[arg(long, value_name = "TEXTE")]
    dart_calibrate: Vec<String>,

    /// (--dart-snapshot) Témoins depuis un fichier : une chaîne par ligne, lignes
    /// vides et lignes commençant par `#` ignorées.
    #[arg(long, value_name = "FICHIER")]
    dart_calibrate_file: Option<PathBuf>,

    /// Extrait toutes les bibliothèques natives (.so ELF) de l'APK — y compris
    /// hors lib/ (assets/libjiagu*.so des packers) — vers --out, puis sort
    /// (mode single). N'exécute pas le pipeline complet.
    #[arg(long)]
    extract_libs: bool,

    /// Extrait de l'APK les entrées dont le chemin correspond au motif, vers
    /// --out. Répétable. Trois formes : chemin exact (`res/raw/plugin`), glob
    /// (`assets/*.so`, `res/raw/*`), ou sous-chaîne (`plugin`). Insensible à la
    /// casse. N'extrait QUE les entrées demandées — l'archive n'est jamais
    /// déballée en entier. Le SHA-256 et le type réel (reniflé sur les octets de
    /// tête, pas l'extension) sont affichés. Mode single.
    #[arg(long, value_name = "MOTIF", num_args = 1..)]
    extract_entry: Vec<String>,

    /// Liste les chemins de toutes les entrées de l'APK, puis sort. Sert à
    /// trouver quoi passer à --extract-entry. Mode single, rien n'est extrait.
    #[arg(long)]
    list_entries: bool,

    /// Inventaire des entrées `assets/` de l'APK, puis sort. RIEN n'est écrit.
    /// Sortie TSV : chemin, taille compressée, taille décompressée, méthode
    /// déclarée, SHA-256 complet, type reniflé sur les octets de tête, entropie.
    /// Passe par le lecteur tolérant (src/parser/apkzip.rs) quand le crate `zip`
    /// refuse l'archive — sans quoi les APK trafiqués du corpus ressortiraient
    /// sans assets. Single ou bulk (--bulk DIR).
    #[arg(long)]
    list_assets: bool,

    /// Extrait les entrées `assets/` vers DIR : les fichiers à plat, nommés comme
    /// --extract-libs (`/` -> `__`, SHA-256 du chemin d'archive au-delà de 200
    /// octets), plus un `assets.json` (SHA-256 de l'APK, une
    /// entrée par asset avec les mêmes champs que --list-assets + le chemin
    /// réellement écrit). Un asset qui est lui-même un ZIP, un APK ou un DEX est
    /// typé et écrit TEL QUEL — pas de déballage récursif. En bulk, un
    /// sous-répertoire par échantillon + un `assets_index.json` global.
    #[arg(long, value_name = "DIR", conflicts_with = "list_assets")]
    extract_assets: Option<PathBuf>,

    /// Empreinte d'ensemble des assets SEULE, puis sort. Rien n'est écrit.
    /// Sortie TSV : sample, empreinte, statut, assets, non_evalues. L'empreinte
    /// n'est émise que si elle porte sur la TOTALITÉ des assets ; sinon la
    /// colonne vaut ABSENTE et `statut` dit pourquoi (aucun-asset, ou incomplet
    /// avec la cause). --assets-include et --assets-max-size sont acceptés ici —
    /// c'est le seul moyen d'observer un statut « incomplet » sur un lot — mais
    /// les filtres par hash sont refusés : l'empreinte ne les honore pas.
    /// Single ou bulk (--bulk DIR).
    #[arg(long, conflicts_with_all = ["list_assets", "extract_assets"])]
    assets_fingerprint: bool,

    /// (--list-assets / --extract-assets / --assets-fingerprint) Ne retient que
    /// les entrées dont le chemin CONTIENT ce motif. Répétable, insensible à la
    /// casse.
    #[arg(long, value_name = "MOTIF", num_args = 1..)]
    assets_include: Vec<String>,

    /// (--list-assets / --extract-assets / --assets-fingerprint) Plafond en octets sur la taille
    /// décompressée. Au-delà, l'asset est ignoré et consigné (jamais d'omission
    /// silencieuse). Contrôlé sur la taille déclarée avant lecture, puis sur la
    /// taille réelle après — le central directory d'une archive trafiquée ment.
    #[arg(long, value_name = "N")]
    assets_max_size: Option<u64>,

    /// (--list-assets / --extract-assets) Ne conserve que les assets dont le
    /// SHA-256 figure dans l'ensemble. Répétable. Pivot sur une charge connue :
    /// « quels binaires du corpus portent cet asset ? ». Sortie TSV étroite
    /// sample / chemin / sha256 ; un échantillon sans correspondance ne produit
    /// aucune ligne. N'écrit rien, sauf si --extract-assets est aussi passé —
    /// auquel cas seuls les assets retenus sont écrits.
    #[arg(long, value_name = "SHA256", num_args = 1..)]
    assets_hash: Vec<String>,

    /// (--list-assets / --extract-assets) Même chose depuis un fichier : un
    /// SHA-256 par ligne, `#` en commentaire, casse indifférente.
    #[arg(long, value_name = "FICHIER")]
    assets_hash_file: Option<PathBuf>,

    /// (--list-assets / --extract-assets) Sens inverse de --assets-hash : RETIRE
    /// les assets déjà qualifiés (polices, libs de SDK, ressources tierces
    /// récurrentes) pour ne laisser que le reliquat. Répétable. Exclusif de
    /// --assets-hash / --assets-hash-file.
    #[arg(
        long,
        value_name = "SHA256",
        num_args = 1..,
        conflicts_with_all = ["assets_hash", "assets_hash_file"]
    )]
    assets_hash_exclude: Vec<String>,

    /// (--list-assets / --extract-assets) Même chose depuis un fichier, même
    /// format que --assets-hash-file.
    #[arg(
        long,
        value_name = "FICHIER",
        conflicts_with_all = ["assets_hash", "assets_hash_file"]
    )]
    assets_hash_exclude_file: Option<PathBuf>,

    /// Points d'entrée DYNAMIQUES : classes de composants atteintes autrement
    /// que par une déclaration au manifest — registerReceiver, startActivity,
    /// startService, bindService, new Intent(ctx, X.class), setClass*,
    /// setComponent, Class.forName. Accepte un **APK ou un DEX brut** (reconnu
    /// au contenu, pas à l'extension), ce qui permet de passer les DEX déballés
    /// des échantillons packés. Single ou bulk (--bulk DIR), puis sort.
    #[arg(long)]
    dyn_entrypoints: bool,

    /// MESURE (jetable) : d'où vient le NOM des cibles de réflexion ?
    /// Classe chaque site Method.invoke / Class.forName / getMethod /
    /// getDeclaredMethod selon la provenance de son registre-nom : const,
    /// decrypt-const (déchiffreur à argument littéral, donc rejouable),
    /// runtime, param, indirect, unknown. Le ratio decrypt-const/runtime dit si
    /// un interpréteur Dalvik de déobfuscation vaut le coup. Accepte un APK ou
    /// un DEX brut (reconnu au contenu). Single ou bulk (--bulk DIR), TSV, puis sort.
    #[arg(long)]
    reflection_inputs: bool,

    /// Audit d'orphelins : partitionne les méthodes NON atteignables depuis les
    /// entrypoints en composantes faiblement connexes, et marque celles qui
    /// contiennent System.loadLibrary. Mesure la saturation des racines à quatre
    /// étages : manifest -> +dynamiques -> +handlers UI -> +<clinit>. Accepte un
    /// **APK ou un DEX brut** (reconnu au contenu) : sans manifeste, les racines
    /// sont heuristiques, ce que reporte `roots_mode`. Single ou bulk (--bulk DIR).
    #[arg(long)]
    orphan_audit: bool,

    /// Sonde une API précise (sous-chaîne de `class->name`, ex.
    /// `System;->loadLibrary` ou `Lorg/c/b;->a`) : dit si c'est un nœud du graphe
    /// et si elle est atteignable depuis les racines (manifest + dyn + ui +
    /// <clinit>), chemins à l'appui. Accepte un APK ou un DEX brut (reconnu au
    /// contenu). Mode single, puis sort.
    #[arg(long, value_name = "API")]
    probe: Option<String>,

    /// Tranche du graphe d'appel autour d'UNE méthode : appelants et appelés
    /// jusqu'à --callgraph-depth, avec l'offset de chaque call site, et chemins
    /// depuis les racines (les mêmes que --orphan-audit). METHOD :
    /// `Lcom/x/Y;->nom(desc)ret` ou `Lcom/x/Y;->nom`, résolu EXACTEMENT sur
    /// classe + nom, sans sous-chaîne. Accepte un APK ou un DEX brut (reconnu au
    /// contenu). Mode single ; résumé texte par défaut, --format json
    /// disponible. --callgraph --legend définit chaque champ.
    #[arg(long, value_name = "METHOD", num_args = 0..=1)]
    callgraph: Option<Option<String>>,

    /// (--callgraph) Profondeur maximale, en sauts d'appel, de chaque côté de la
    /// cible. Défaut : 2.
    #[arg(long, value_name = "N")]
    callgraph_depth: Option<usize>,

    /// (--callgraph) Sens du parcours. Défaut : both.
    #[arg(long, value_enum, value_name = "SENS")]
    callgraph_direction: Option<CallgraphDirection>,

    /// (--callgraph) Plafond de nœuds retenus, cible comprise ; au-delà la
    /// tranche est marquée tronquée. Défaut : 500.
    #[arg(long, value_name = "N")]
    callgraph_max_nodes: Option<usize>,

    /// Bytecode sites of every DEX (APK or raw DEX, recognised by content) that
    /// reference a method, virtual and interface dispatch included, or a
    /// string: --dex-xrefs-method, --dex-xrefs-string. Single mode; text by
    /// default, --format json available. --dex-xrefs --legend defines every
    /// field.
    #[arg(long)]
    dex_xrefs: bool,

    /// (--dex-xrefs) `Lcls;->name` or `Lcls;->name(params)return`. Repeatable.
    #[arg(long, value_name = "METHOD")]
    dex_xrefs_method: Vec<String>,

    /// (--dex-xrefs) Substring of a const-string, case-insensitive. Repeatable.
    #[arg(long, value_name = "SUBSTRING", allow_hyphen_values = true)]
    dex_xrefs_string: Vec<String>,

    /// (--dex-xrefs) Also keep the invoke-* whose method names a superclass, a
    /// subclass or an implemented interface of the target class, same name and
    /// descriptor.
    #[arg(long)]
    dex_xrefs_hierarchy: bool,

    /// (--dex-xrefs) References rendered at most per target; refs_total stays
    /// exact. Default 2000.
    #[arg(long, value_name = "N")]
    dex_xrefs_max: Option<usize>,

    /// Surface d'API DÉCLARÉE par les annotations : verbe HTTP, gabarit de route
    /// et noms de paramètres depuis Retrofit (@GET, @POST, @Path, @Query…),
    /// noms sérialisés depuis Gson (@SerializedName). Lit
    /// l'annotation_directory_item, aucune instruction : une route construite à
    /// l'exécution lui est invisible, et une sortie vide veut dire « pas
    /// Retrofit », pas « pas de route » (--api-surface --legend). Accepte APK ou
    /// DEX brut, single ou bulk. Sortie TSV, --format json disponible.
    #[arg(long)]
    api_surface: bool,

    /// Chaînes littérales du pool DEX. Sans motif : dump complet. Avec un ou
    /// plusieurs motifs (répéter l'option) : ne sort que les chaînes qui les
    /// contiennent, comparaison INSENSIBLE À LA CASSE. Accepte APK ou DEX brut,
    /// single ou bulk. Sortie TSV : sample, motif, chaine.
    #[arg(long, value_name = "MOTIF", num_args = 0..)]
    strings: Option<Vec<String>>,

    /// Résout un NOM de ressource (la clé de `R.<type>.<nom>`) en type,
    /// identifiant et valeur, en lisant `resources.arsc`. Répétable. Un même nom
    /// peut exister dans plusieurs types : toutes les correspondances sortent.
    /// Sortie TSV : sample, type, nom, id en hexadécimal, valeur. Single ou bulk
    /// (--bulk DIR), --format json disponible.
    #[arg(long, value_name = "NOM")]
    resource: Vec<String>,

    /// Résout un IDENTIFIANT de ressource en type, nom et valeur. Trois formes
    /// acceptées : 0x7f110228, 7f110228, 2131886120 — une suite de chiffres est
    /// lue en décimal puis en hexadécimal, et la lecture qui résout est retenue.
    /// Répétable. Même sortie que --resource. Single ou bulk.
    #[arg(long, value_name = "ID")]
    resource_id: Vec<String>,

    /// Dump de la table des ressources, nom vers valeur. Sans argument : tout.
    /// Avec un ou plusieurs types (répéter l'option) : seulement ceux-là
    /// (string, layout, drawable, id…). Sortie TSV : sample, type, nom, id en
    /// hexadécimal, valeur. Single ou bulk.
    #[arg(long, value_name = "TYPE", num_args = 0.., conflicts_with_all = ["resource", "resource_id"])]
    resources: Option<Vec<String>>,

    /// Jointure DEX -> ressources : balaye les constantes entières des
    /// classes*.dex dans la plage des packages de la table, ne retient que
    /// celles qui désignent une entrée RÉELLE, et rend une ligne par usage —
    /// classe, méthode, offset, id, type, nom, valeur, origine, consommateur.
    /// Le résumé de fin de passe donne de quoi encadrer le taux de faux
    /// positifs (--resource-xref --legend). Single ou bulk.
    #[arg(long, conflicts_with_all = ["resource", "resource_id", "resources"])]
    resource_xref: bool,

    /// Ressources qu'AUCUNE constante du DEX ne référence. « Orpheline » veut
    /// dire NON RÉFÉRENCÉE DEPUIS LE CODE, jamais « inutilisée » : une ressource
    /// citée par un layout, un style ou le manifeste est orpheline ici tout en
    /// étant parfaitement utilisée. Même sortie TSV que --resources. Single ou bulk.
    #[arg(long, conflicts_with_all = ["resource", "resource_id", "resources", "resource_xref"])]
    resource_orphans: bool,

    /// Inventaire complet du AndroidManifest.xml (permissions, composants,
    /// intent-filters, points d'entrée dérivés) puis sort. Fonctionne en single
    /// (APK en argument) comme en bulk (--bulk DIR).
    #[arg(long, conflicts_with_all = ["cert", "dating"])]
    manifest: bool,

    /// Inventaire de la signature : schémas v1/v2/v3/v3.1 et certificats X.509
    /// (DN, validité, empreintes) puis sort. Single ou bulk.
    #[arg(long, conflicts_with = "dating")]
    cert: bool,

    /// Indicateurs de datation bruts : dates de signature, planchers de chaîne de
    /// build (format DEX, schémas, compileSdk, versions de bibliothèques),
    /// horodatages de l'archive, littéraux de date du code, cibles d'API.
    /// Aucune date n'est estimée — voir --dating --legend. Single ou bulk.
    #[arg(long)]
    dating: bool,

    /// Diff sémantique de deux DEX (ou APK) par empreinte d'opcodes. Prend deux
    /// entrées A et B ; chaque entrée est un DEX brut ou un APK (reconnu au
    /// contenu). Mesure « même arbre source » en s'affranchissant du renommage
    /// de package et de ProGuard : de chaque méthode seule la séquence de
    /// mnémoniques est retenue. Puis sort.
    /// Réf. : Lee, Jung, Kim & Kim, ICTC 2019, p. 178-183 (vérifiée à la source).
    #[arg(long, value_names = ["A", "B"], num_args = 2)]
    diff_dex: Option<Vec<PathBuf>>,

    /// Banc de fidélité : compare deux bundles OUT/<sha256> de la MÊME entrée,
    /// produits par deux révisions de dex-decompiler. Compteurs de
    /// fidelity.json, puis méthodes qui gagnent (régressions) ou perdent
    /// (corrections) un défaut. Code de sortie : 0 sans dégradation, 1 si un
    /// compteur de défauts monte ou si methods_clean baisse, 2 en cas d'erreur
    /// d'usage. --format json disponible ; --bundle --legend définit les
    /// défauts. Puis sort.
    #[arg(long, value_names = ["A", "B"], num_args = 2)]
    bench_diff: Option<Vec<PathBuf>>,

    /// (--diff-dex) Ne comparer que les classes dont le descripteur Dalvik
    /// commence par ce préfixe (ex. Lcom/dy/). Répétable — passer les préfixes
    /// applicatifs des DEUX côtés. Sans lui : exclusion best-effort des libs.
    #[arg(long, value_name = "PREFIXE", num_args = 1..)]
    diff_include: Vec<String>,

    /// (--diff-dex) Seuil de Jaccard des méthodes au-delà duquel deux classes
    /// non identiques sont dites « proches ». ⚠️ 0.85 est un paramètre de cet
    /// outil, PAS un seuil empirique publié — ne pas l'attribuer au papier.
    #[arg(long, default_value_t = 0.85)]
    diff_threshold: f64,

    /// (--diff-dex) Taille de fenêtre du n-gram global de mots-méthodes, comme
    /// dans le papier. Défaut : 2.
    #[arg(long, default_value_t = 2)]
    diff_ngram: usize,

    /// (--diff-dex) Substitution `DEPUIS=VERS` appliquée au descripteur de classe
    /// pour construire la CLÉ d'appariement (ex. `com/duiyun=com/dy`). Répétable.
    /// N'affecte ni les empreintes, ni les mesures, ni les noms affichés. Sans
    /// elle, entre deux namespaces différents, l'appariement par nom échoue et on
    /// retombe sur le glouton par empreinte — qui mélange les POJO.
    #[arg(long, value_name = "DEPUIS=VERS", num_args = 1..)]
    diff_normalize: Vec<String>,

    /// Désassemble les classes dont le descripteur Dalvik contient l'un des
    /// motifs, avec les opérandes indexées RÉSOLUES en clair (chaînes, types,
    /// méthodes, champs). Accepte un APK ou un DEX brut, reconnu au contenu.
    /// Complément de --diff-dex, qui est aveugle aux opérandes. Ce n'est PAS un
    /// décompilateur — pas de reconstruction de flot ni de types. Puis sort.
    #[arg(long, value_name = "MOTIF", num_args = 0..)]
    disasm: Option<Vec<String>>,

    /// Balayage des capacités (accessibilité, SMS, overlay, exécution, chargement
    /// de DEX…) : sites invoke, const-string et sget du code applicatif qui
    /// correspondent aux motifs de --capabilities --legend. Même sélection de
    /// classes que --disasm. APK ou DEX brut, mode single ; texte par défaut,
    /// --format json disponible. Un site relevé n'est pas une preuve
    /// d'atteignabilité.
    #[arg(long, value_name = "MOTIF", num_args = 0..)]
    capabilities: Option<Vec<String>>,

    /// (--capabilities) Préfixe de descripteur Dalvik exclu en plus des
    /// bibliothèques connues. Répétable.
    #[arg(long, value_name = "PREFIXE")]
    capabilities_exclude: Vec<String>,

    /// (--disasm) Substitution `DEPUIS=VERS` appliquée aux descripteurs et aux
    /// chaînes avant affichage, pour comparer deux lots de namespaces
    /// différents (ex. `com/duiyun=com/dy`). Répétable. N'affecte que
    /// l'affichage, jamais l'empreinte d'opcodes.
    #[arg(long, value_name = "DEPUIS=VERS", num_args = 1..)]
    disasm_normalize: Vec<String>,

    /// Décompile en Java (dex-decompiler) les classes dont le descripteur
    /// Dalvik contient l'un des motifs. Même sélection que --disasm :
    /// sous-chaîne insensible à la casse, répétable, sans motif = toutes les
    /// classes. Accepte un APK ou un DEX brut, reconnu au contenu. Java sur
    /// stdout, puis sort.
    #[arg(long, value_name = "MOTIF", num_args = 0..)]
    decompile: Option<Vec<String>>,

    /// Écrit OUT/<sha256 de l'entrée>/ : manifeste, signature, datation,
    /// règles, chaînes, points d'entrée dynamiques, et chaque classe
    /// désassemblée et décompilée. Accepte un APK ou un DEX brut, reconnu au
    /// contenu. Mode single : `drakkar <APK> --bundle <OUT>`. Refuse un
    /// répertoire existant sans --overwrite. --bundle --legend définit chaque
    /// fichier et chaque champ. Rapport sur stdout, --format json disponible.
    #[arg(long, value_name = "OUT", num_args = 0..=1, conflicts_with = "bulk")]
    bundle: Option<Option<PathBuf>>,

    /// (--bundle) Écrit aussi OUT/<sha256>.bundle.zip : tout le répertoire du
    /// bundle sous `<sha256>/`, octets déterministes. Refuse une archive
    /// existante sans --overwrite. Chemin, taille et SHA-256 dans le rapport.
    #[arg(long)]
    archive: bool,

    /// Diff EXPLIQUÉ de deux DEX (ou APK), en mémoire : compare les opérandes
    /// RÉSOLUES des méthodes de même empreinte d'opcodes, index par index, et
    /// catégorise chaque divergence (chaîne / cible de méthode / type / champ
    /// réel / champ renommé). Ferme l'angle mort de --diff-dex, qui est aveugle
    /// aux opérandes. Sortie colorée. Puis sort.
    #[arg(long, value_names = ["A", "B"], num_args = 2)]
    diff_explain: Option<Vec<PathBuf>>,

    /// (--diff-explain) Ne comparer que les classes dont le descripteur Dalvik
    /// commence par ce préfixe. Répétable — passer les préfixes des DEUX côtés.
    #[arg(long, value_name = "PREFIXE", num_args = 1..)]
    explain_include: Vec<String>,

    /// (--diff-explain) Substitution `DEPUIS=VERS` appliquée AVANT comparaison
    /// (ex. `com/duiyun=com/dy`). Répétable. Indispensable entre deux lots de
    /// namespaces différents, sinon chaque opérande diverge sur le namespace.
    #[arg(long, value_name = "DEPUIS=VERS", num_args = 1..)]
    explain_normalize: Vec<String>,

    /// (--diff-explain) Lignes de contexte identiques affichées autour de chaque
    /// changement dans le rendu aligné par LCS. 0 = changements seuls.
    #[arg(long, default_value_t = 3)]
    explain_context: usize,

    /// (--diff-explain) Plafond d'instructions par méthode pour l'alignement
    /// LCS. La table de programmation dynamique est en O(n·m) en temps et en
    /// mémoire ; au-delà la méthode est signalée mais pas alignée.
    #[arg(long, default_value_t = 2000)]
    explain_align_cap: usize,

    /// Diff des POOLS DE CHAÎNES de deux DEX (ou APK). Complément indispensable
    /// de --diff-explain : un champ `static final String` n'est pas écrit par une
    /// instruction (sa valeur vit dans `encoded_static_values`), donc les diffs
    /// d'instructions y sont aveugles — endpoints C2 compris. Le pool, lui,
    /// contient tout. Divergences classées par nature. Puis sort.
    #[arg(long, value_names = ["A", "B"], num_args = 2)]
    diff_strings: Option<Vec<PathBuf>>,

    /// (--diff-strings) Substitution `DEPUIS=VERS` appliquée AVANT comparaison.
    /// Répétable. Ex. `com/duiyun=com/dy`, ou `spyzie=<MARQUE>` et
    /// `safespy=<MARQUE>` pour ne garder que ce qui diffère au-delà du nom.
    #[arg(long, value_name = "DEPUIS=VERS", num_args = 1..)]
    strings_normalize: Vec<String>,

    /// (--diff-strings) Masque le bruit structurel du format DEX : descripteurs
    /// Dalvik et identifiants nus (noms de méthodes, de champs). Ne garde que
    /// les vraies constantes.
    #[arg(long)]
    strings_literals: bool,

    /// (--diff-strings) Ignore les chaînes plus courtes que N caractères.
    #[arg(long, default_value_t = 0)]
    strings_min_len: usize,

    /// Matrice de similarité TOUS-CONTRE-TOUS sur un répertoire d'échantillons
    /// (APK ou DEX, reconnus au contenu). Chaque entrée n'est parsée QU'UNE FOIS,
    /// puis les n(n-1)/2 comparaisons se font sur des ensembles en mémoire.
    /// Sort la matrice, le classement des paires et un regroupement par lien
    /// simple. Puis sort.
    #[arg(long, value_name = "DIR")]
    diff_matrix: Option<PathBuf>,

    /// (--diff-matrix) Métrique qui pilote la matrice et le regroupement.
    /// `opcodes` = « même moteur ? », `strings` = « mêmes constantes ? ».
    /// Les deux sont calculées dans tous les cas.
    #[arg(long, value_name = "NOM", default_value = "opcodes")]
    matrix_metric: String,

    /// (--diff-matrix) Substitution `DEPUIS=VERS` appliquée aux descripteurs ET
    /// aux chaînes avant comparaison. Répétable. Indispensable sur un lot
    /// multi-namespace (`com/duiyun=com/dy`), sinon les descripteurs font
    /// chuter la similarité pour une raison qui n'a rien à voir avec le code.
    #[arg(long, value_name = "DEPUIS=VERS", num_args = 1..)]
    matrix_normalize: Vec<String>,

    /// (--diff-matrix) Seuil de regroupement par lien simple.
    #[arg(long, default_value_t = 0.85)]
    matrix_threshold: f64,

    /// (--diff-matrix) Nombre de paires listées dans le classement. 0 = toutes.
    #[arg(long, default_value_t = 40)]
    matrix_top: usize,

    /// Couleur des sorties qui en ont. `auto` (défaut) n'émet des séquences ANSI
    /// que si stdout est un terminal et que NO_COLOR est absent.
    #[arg(long, value_name = "QUAND", default_value = "auto")]
    color: String,

    /// Rendu des sorties --manifest / --cert.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,

    /// Fichier de sortie du JSON (--format json | both). Sans lui, `json` écrit
    /// sur stdout ; `both` l'exige pour ne jamais mélanger les deux flux.
    #[arg(long, value_name = "FILE")]
    json_out: Option<PathBuf>,

    /// Affiche la légende des étiquettes et règles de dérivation, puis sort.
    /// Se combine avec --manifest, --cert, --dating, --enrich, --decompile,
    /// --bundle, --native, --native-strings, --dart-snapshot, --capabilities,
    /// --callgraph ou --dex-xrefs.
    #[arg(long)]
    legend: bool,

    /// Enrichit une liste de SHA-256 via les services externes : `vt`, `koodous`,
    /// ou les deux séparés par une virgule. Les jetons se lisent dans
    /// VT_API_KEY et KOODOUS_TOKEN — jamais en argument.
    #[arg(long, value_name = "SOURCES")]
    enrich: Option<String>,

    /// Entrée de --enrich : CSV de datation (colonne file_sha256), liste d'un
    /// hachage par ligne, répertoire de *.dating.json, ou `-` pour stdin.
    #[arg(long, value_name = "PATH", default_value = "-")]
    enrich_input: PathBuf,

    /// Cache des réponses brutes, un sous-répertoire par service. Une réponse
    /// déjà obtenue n'est jamais redemandée : le lot est reprenable.
    #[arg(long, value_name = "DIR", default_value = "./cache/enrich")]
    cache: PathBuf,

    /// Requêtes par minute et par service. 4 = quota public VirusTotal.
    #[arg(long, default_value_t = 4)]
    rate: u32,

    /// Ignore le cache et refait tous les appels.
    #[arg(long)]
    force: bool,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        // Les journaux vont sur stderr : stdout est réservé aux données (JSON,
        // CSV, tableaux), pour que `| jq` et `> fichier` restent propres.
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();

    // Un --assets-* sans mode actif serait ignoré en silence. Sur un filtre par
    // hash, cela rendrait un inventaire complet en le faisant passer pour le
    // résultat d'un filtrage : l'absence de correspondance se lirait comme une
    // correspondance universelle.
    let assets_mode = cli.list_assets || cli.extract_assets.is_some() || cli.assets_fingerprint;
    let resource_mode = !cli.resource.is_empty()
        || !cli.resource_id.is_empty()
        || cli.resources.is_some()
        || cli.resource_xref
        || cli.resource_orphans;
    let assets_tuning = !cli.assets_include.is_empty()
        || cli.assets_max_size.is_some()
        || !cli.assets_hash.is_empty()
        || cli.assets_hash_file.is_some()
        || !cli.assets_hash_exclude.is_empty()
        || cli.assets_hash_exclude_file.is_some();
    if assets_tuning && !assets_mode {
        bail!(
            "les options --assets-* n'ont d'effet qu'avec --list-assets, \
             --extract-assets <DIR> ou --assets-fingerprint"
        );
    }

    // Même règle pour --native-disasm : un réglage ignoré ferait passer un rapport
    // sans désassemblage pour le résultat demandé.
    if cli.native_disasm && !cli.native {
        bail!("--native-disasm requiert --native : drakkar <APK> --native --native-disasm");
    }
    let disasm_tuning = cli.disasm_depth.is_some() || cli.disasm_max_insns.is_some();
    if (disasm_tuning || cli.disasm_full) && !cli.native_disasm {
        bail!(
            "--disasm-depth, --disasm-max-insns et --disasm-full n'ont d'effet qu'avec \
             --native --native-disasm"
        );
    }
    if cli.disasm_max_insns == Some(0) {
        bail!("--disasm-max-insns doit valoir au moins 1");
    }
    let roots_tuning =
        !cli.native_root.is_empty() || cli.native_roots.is_some() || cli.native_string_index;
    if roots_tuning && !cli.native_disasm {
        bail!(
            "--native-root, --native-roots et --native-string-index n'ont d'effet qu'avec \
             --native --native-disasm"
        );
    }
    if !cli.native_symex.is_empty() && !cli.native {
        bail!(
            "--native-symex requiert --native : drakkar <APK|ELF> --native --native-symex \
             <elf|*>@<début> --native-symex-watch <adresses>"
        );
    }
    let symex_tuning = !cli.native_symex_watch.is_empty()
        || cli.native_symex_entry.is_some()
        || cli.native_symex_depth.is_some()
        || cli.native_symex_max_insns.is_some()
        || cli.native_symex_max_paths.is_some()
        || cli.native_symex_fragment_max.is_some()
        || cli.native_symex_callee_forks.is_some()
        || cli.native_symex_refine.is_some()
        || !cli.native_symex_follow.is_empty()
        || cli.native_symex_undirected
        || !cli.native_symex_peek.is_empty();
    if symex_tuning && cli.native_symex.is_empty() {
        bail!(
            "--native-symex-watch, --native-symex-entry, --native-symex-depth, \
             --native-symex-max-insns, --native-symex-max-paths, \
             --native-symex-fragment-max, --native-symex-callee-forks, \
             --native-symex-refine, --native-symex-follow, --native-symex-undirected \
             et --native-symex-peek n'ont d'effet qu'avec --native-symex"
        );
    }
    if !cli.native_xrefs.is_empty() && !cli.native {
        bail!(
            "--native-xrefs requiert --native : drakkar <APK|ELF> --native --native-xrefs \
             <elf|*>@<adresse>[,<adresse>...]"
        );
    }
    if cli.native_xrefs_max.is_some() && cli.native_xrefs.is_empty() {
        bail!("--native-xrefs-max n'a d'effet qu'avec --native-xrefs");
    }
    if !cli.native_words.is_empty() && !cli.native {
        bail!(
            "--native-words requiert --native : drakkar <APK|ELF> --native --native-words \
             <elf|*>@<adresse>:<nombre>[,<adresse>:<nombre>...]"
        );
    }
    if cli.native_vtables.is_some() && !cli.native {
        bail!(
            "--native-vtables requiert --native : drakkar <APK|ELF> --native \
             --native-vtables <elf|*>"
        );
    }
    let vtables_tuning = !cli.native_vtables_fn.is_empty()
        || cli.native_vtables_slot.is_some()
        || cli.native_vtables_size.is_some()
        || !cli.native_vtables_at.is_empty()
        || cli.native_vtables_max.is_some()
        || cli.native_vtables_refs;
    if vtables_tuning && cli.native_vtables.is_none() {
        bail!(
            "--native-vtables-fn, --native-vtables-slot, --native-vtables-size, \
             --native-vtables-at, --native-vtables-max et --native-vtables-refs n'ont d'effet \
             qu'avec --native-vtables"
        );
    }
    if cli.native_labels.is_some() && !cli.native {
        bail!(
            "--native-labels requiert --native : drakkar <APK|ELF> --native \
             --native-labels <elf|*>"
        );
    }
    let labels_tuning = !cli.native_labels_fn.is_empty()
        || !cli.native_labels_match.is_empty()
        || cli.native_labels_max.is_some()
        || cli.native_labels_strings_max.is_some()
        || cli.native_labels_fragment_fanout.is_some();
    if labels_tuning && cli.native_labels.is_none() {
        bail!(
            "--native-labels-fn, --native-labels-match, --native-labels-max, \
             --native-labels-strings-max et --native-labels-fragment-fanout n'ont d'effet \
             qu'avec --native-labels"
        );
    }
    if cli.native_find.is_some() && !cli.native {
        bail!(
            "--native-find requiert --native : drakkar <APK|ELF> --native \
             --native-find <elf|*> --native-find-off=<décalage>[,<décalage>...]"
        );
    }
    let find_tuning = !cli.native_find_off.is_empty()
        || !cli.native_find_access.is_empty()
        || !cli.native_find_size.is_empty()
        || cli.native_find_base.is_some()
        || !cli.native_find_in.is_empty()
        || cli.native_find_max.is_some();
    if find_tuning && cli.native_find.is_none() {
        bail!(
            "--native-find-off, --native-find-access, --native-find-size, --native-find-base, \
             --native-find-in et --native-find-max n'ont d'effet qu'avec --native-find"
        );
    }
    if cli.native_slice.is_some() && !cli.native {
        bail!(
            "--native-slice requiert --native : drakkar <APK|ELF> --native \
             --native-slice <elf|*>@<début> --native-slice-at=<adresse>:<emplacement>[,...]"
        );
    }
    let slice_tuning = !cli.native_slice_at.is_empty()
        || cli.native_slice_depth.is_some()
        || !cli.native_slice_follow.is_empty()
        || cli.native_slice_max_steps.is_some()
        || cli.native_slice_max_sources.is_some()
        || !cli.native_slice_state.is_empty();
    if slice_tuning && cli.native_slice.is_none() {
        bail!(
            "--native-slice-at, --native-slice-depth, --native-slice-follow, \
             --native-slice-max-steps, --native-slice-max-sources et --native-slice-state \
             n'ont d'effet qu'avec --native-slice"
        );
    }
    if cli.native_async_graph.is_some() && !cli.native {
        bail!(
            "--native-async-graph requiert --native : drakkar <APK|ELF> --native \
             --native-async-graph <elf|*> --native-async-from=<adresse>[,...]"
        );
    }
    let async_tuning = !cli.native_async_from.is_empty()
        || !cli.native_async_to.is_empty()
        || !cli.native_async_path.is_empty()
        || cli.native_async_depth.is_some()
        || cli.native_async_max.is_some()
        || !cli.native_async_kinds.is_empty();
    if async_tuning && cli.native_async_graph.is_none() {
        bail!(
            "--native-async-from, --native-async-to, --native-async-path, \
             --native-async-depth, --native-async-max et --native-async-kinds n'ont d'effet \
             qu'avec --native-async-graph"
        );
    }
    if cli.native_fields.is_some() && !cli.native {
        bail!(
            "--native-fields requiert --native : drakkar <APK|ELF> --native \
             --native-fields <elf|*>"
        );
    }
    let fields_tuning = !cli.native_fields_fn.is_empty()
        || !cli.native_fields_name.is_empty()
        || cli.native_fields_min.is_some()
        || cli.native_fields_fragment_fanout.is_some()
        || cli.native_fields_max.is_some();
    if fields_tuning && cli.native_fields.is_none() {
        bail!(
            "--native-fields-fn, --native-fields-name, --native-fields-min, \
             --native-fields-fragment-fanout et --native-fields-max n'ont d'effet qu'avec \
             --native-fields"
        );
    }
    if cli.native_vcalls.is_some() && !cli.native {
        bail!(
            "--native-vcalls requires --native: drakkar <APK|ELF> --native \
             --native-vcalls <elf|*> --native-vcalls-slot=<offset>[,<offset>...]"
        );
    }
    let vcalls_tuning = !cli.native_vcalls_slot.is_empty()
        || !cli.native_vcalls_in.is_empty()
        || cli.native_vcalls_max.is_some()
        || cli.native_vcalls_fragment_fanout.is_some();
    if vcalls_tuning && cli.native_vcalls.is_none() {
        bail!(
            "--native-vcalls-slot, --native-vcalls-in, --native-vcalls-max and \
             --native-vcalls-fragment-fanout only take effect with --native-vcalls"
        );
    }
    let native_strings_tuning =
        cli.min_length.is_some() || cli.elf.is_some() || cli.xrefs || cli.crates;
    if native_strings_tuning && cli.native_strings.is_none() {
        bail!("--min-length, --elf, --xrefs et --crates n'ont d'effet qu'avec --native-strings");
    }
    if cli.min_length == Some(0) {
        bail!("--min-length doit valoir au moins 1");
    }
    let dart_tuning = cli.dart_max_rows.is_some()
        || !cli.dart_calibrate.is_empty()
        || cli.dart_calibrate_file.is_some();
    if dart_tuning && !cli.dart_snapshot {
        bail!(
            "--dart-max-rows, --dart-calibrate et --dart-calibrate-file n'ont d'effet qu'avec \
             --dart-snapshot"
        );
    }
    if cli.dart_calibrate.iter().any(String::is_empty) {
        bail!("--dart-calibrate : témoin vide");
    }
    if !cli.capabilities_exclude.is_empty() && cli.capabilities.is_none() {
        bail!("--capabilities-exclude n'a d'effet qu'avec --capabilities");
    }
    let callgraph_tuning = cli.callgraph_depth.is_some()
        || cli.callgraph_direction.is_some()
        || cli.callgraph_max_nodes.is_some();
    if callgraph_tuning && cli.callgraph.is_none() {
        bail!(
            "--callgraph-depth, --callgraph-direction et --callgraph-max-nodes n'ont d'effet \
             qu'avec --callgraph"
        );
    }
    if cli.callgraph_max_nodes == Some(0) {
        bail!("--callgraph-max-nodes doit valoir au moins 1");
    }
    let dex_xrefs_tuning = !cli.dex_xrefs_method.is_empty()
        || !cli.dex_xrefs_string.is_empty()
        || cli.dex_xrefs_hierarchy
        || cli.dex_xrefs_max.is_some();
    if dex_xrefs_tuning && !cli.dex_xrefs {
        bail!(
            "--dex-xrefs-method, --dex-xrefs-string, --dex-xrefs-hierarchy and \
             --dex-xrefs-max only take effect with --dex-xrefs"
        );
    }
    check_archive(&cli)?;

    // Point de normalisation unique : un XAPK devient son base en mémoire, et
    // `src` est ce que reçoivent les analyses. --list-entries et --extract-entry
    // lisent le conteneur brut.
    let raw_container = cli.list_entries || !cli.extract_entry.is_empty();
    let resolved = match &cli.apk {
        Some(path) if raw_container => Some(parser::xapk::Input::plain(path)),
        Some(path) => Some(parser::xapk::resolve(path)?),
        None => None,
    };
    let src = resolved.as_ref().map(|i| i.source());
    let splits = resolved.as_ref().map_or(&[][..], |i| i.splits());

    // Sortie rapide : audit d'architecture native seul (pas de moteur de règles,
    // pas de catalogue MITRE) — lit uniquement les en-têtes ELF, en mémoire.
    if cli.native_arch {
        reject_format(
            "--native-arch",
            cli.format,
            "cet audit d'en-têtes ELF n'a pas de forme structurée ; pour un inventaire des \
             binaires natifs, passer par --list-assets (TSV) ou --extract-libs",
        )?;
        let Some(apk) = src else {
            bail!("--native-arch requiert un APK (mode single)");
        };
        let summary = parser::native_arch::scan_apk_file(apk, splits)?;
        print_native_arch(&summary);
        return Ok(());
    }

    // Sortie rapide : analyse statique des ELF et liaison JNI avec le DEX. Ni
    // catalogue MITRE ni moteur de règles.
    if cli.native {
        if cli.legend {
            println!("{}", parser::native_static::legend());
            return Ok(());
        }
        if cli.format == Format::Csv {
            bail!("--format csv n'existe pas pour --native : passer --format json ou both");
        }
        if cli.disasm_full && !cli.format.wants_text() {
            bail!(
                "--disasm-full ne concerne que la sortie texte, le JSON porte toujours les \
                 instructions : retirer --disasm-full, ou passer --format text ou both"
            );
        }
        check_json_dest(cli.format, cli.json_out.as_deref())?;
        let Some(input) = src else {
            bail!("--native requiert un APK ou un ELF (mode single)");
        };
        let mut listings = Vec::new();
        for spec in &cli.native_listing {
            match parser::native_static::parse_listing_spec(spec) {
                Ok(parsed) => listings.push(parsed),
                Err(why) => bail!("--native-listing {spec:?} : {why}"),
            }
        }
        if !listings.is_empty() && !cli.native_disasm {
            bail!("--native-listing requiert --native-disasm");
        }
        let mut symex_specs = Vec::new();
        for spec in &cli.native_symex {
            match parser::native_static::parse_symex_spec(spec) {
                Ok(parsed) => symex_specs.push(parsed),
                Err(why) => bail!("--native-symex {spec:?} : {why}"),
            }
        }
        let symex = symex_options(&cli, symex_specs.len())?;
        let mut xrefs_specs = Vec::new();
        for spec in &cli.native_xrefs {
            match parser::native_static::parse_xrefs_spec(spec) {
                Ok(parsed) => xrefs_specs.push(parsed),
                Err(why) => bail!("--native-xrefs {spec:?} : {why}"),
            }
        }
        let xrefs_max = cli
            .native_xrefs_max
            .unwrap_or(parser::native_static::DEFAULT_XREFS_MAX);
        let mut words_specs = Vec::new();
        for spec in &cli.native_words {
            match parser::native_static::parse_words_spec(spec) {
                Ok(parsed) => words_specs.push(parsed),
                Err(why) => bail!("--native-words {spec:?} : {why}"),
            }
        }
        let vtables = vtables_options(&cli)?;
        let labels = labels_options(&cli)?;
        let find = find_options(&cli)?;
        let (slice_spec, slice) = slice_options(&cli)?;
        let async_graph = async_graph_options(&cli)?;
        let fields = fields_options(&cli)?;
        let vcalls = vcalls_options(&cli)?;
        let mut options = parser::native_static::DisasmOptions::default();
        if let Some(depth) = cli.disasm_depth {
            options.depth = depth;
        }
        if let Some(max_insns) = cli.disasm_max_insns {
            options.max_insns = max_insns;
        }
        for spec in &cli.native_root {
            match parser::native_static::parse_root_spec(spec) {
                Ok(root) => options.roots.push(root),
                Err(why) => bail!("--native-root {spec:?} : {why}"),
            }
        }
        options.export_roots = cli.native_roots == Some(NativeRoots::Exports);
        options.string_index = cli.native_string_index;
        let disasm = cli.native_disasm.then_some(&options);
        let mut dex = Vec::new();
        for path in &cli.native_dex {
            dex.push(parser::xapk::resolve(path)?.source().clone());
        }
        let elf = input
            .as_path()
            .filter(|p| parser::native_static::is_elf_file(p));
        let mut report = match elf {
            Some(elf) => parser::native_static::analyze_elf_file(elf, &dex, disasm)?,
            None => parser::native_static::analyze_apk(input, splits, &dex, disasm)?,
        };
        parser::native_static::add_listings(
            &mut report,
            input,
            splits,
            &listings,
            options.max_insns,
        );
        parser::native_static::add_symex(&mut report, input, splits, &symex_specs, &symex);
        parser::native_static::add_xrefs(&mut report, input, splits, &xrefs_specs, xrefs_max);
        parser::native_static::add_words(&mut report, input, splits, &words_specs);
        parser::native_static::add_vtables(&mut report, input, splits, vtables.as_ref());
        parser::native_static::add_labels(&mut report, input, splits, labels.as_ref());
        parser::native_static::add_find(&mut report, input, splits, find.as_ref());
        parser::native_static::add_slice(&mut report, input, splits, slice_spec.as_ref(), &slice);
        parser::native_static::add_async_graph(&mut report, input, splits, async_graph.as_ref());
        parser::native_static::add_fields(&mut report, input, splits, fields.as_ref());
        parser::native_static::add_vcalls(&mut report, input, splits, vcalls.as_ref());
        if cli.format.wants_text() {
            print_native(&report, cli.disasm_full);
        }
        if cli.format.wants_json() {
            emit_json(&report, cli.json_out.as_deref())?;
        }
        return Ok(());
    }

    // Sortie rapide : chaînes des ELF, écrites en flux dans un fichier. Ni
    // catalogue MITRE ni moteur de règles.
    if let Some(motifs) = &cli.native_strings {
        use parser::native_static::native_strings;
        if cli.legend {
            println!("{}", native_strings::legend());
            return Ok(());
        }
        if matches!(cli.format, Format::Both | Format::Csv) {
            bail!(
                "--native-strings ne rend que du JSON, écrit en flux dans --json-out : \
                 --format both et --format csv y sont refusés plutôt qu'ignorés"
            );
        }
        let Some(dest) = cli.json_out.as_deref() else {
            bail!(
                "--native-strings écrit son rapport en flux dans un fichier, jamais seulement \
                 sur stdout : passer --json-out <FILE>"
            );
        };
        let Some(input) = src else {
            bail!("--native-strings requiert un APK, un XAPK ou un ELF (mode single)");
        };
        let options = native_strings::Options {
            patterns: motifs.clone(),
            min_length: cli.min_length.unwrap_or(native_strings::DEFAULT_MIN_LENGTH),
            elf: cli.elf.clone(),
            xrefs: cli.xrefs,
            crates: cli.crates,
        };
        let outcome = native_strings::run(input, splits, &options, dest)?;
        for line in outcome.stderr_lines(&input.to_string()) {
            eprintln!("{line}");
        }
        eprintln!("JSON écrit dans {}", dest.display());
        if let Some(elf) = options.elf.as_deref().filter(|_| outcome.elfs.is_empty()) {
            bail!("--elf {elf} : aucun ELF de ce chemin (elfs_not_selected dans le rapport)");
        }
        return Ok(());
    }

    // Sortie rapide : instantané Dart AOT. Ni catalogue MITRE ni moteur de règles.
    if cli.dart_snapshot {
        if cli.legend {
            println!("{}", parser::dart_snapshot::legend());
            return Ok(());
        }
        if cli.format == Format::Csv {
            bail!("--format csv n'existe pas pour --dart-snapshot : passer --format json ou both");
        }
        check_json_dest(cli.format, cli.json_out.as_deref())?;
        let Some(input) = src else {
            bail!("--dart-snapshot requiert un APK ou un ELF (mode single)");
        };
        let mut witnesses = None;
        if !cli.dart_calibrate.is_empty() || cli.dart_calibrate_file.is_some() {
            let mut list = cli.dart_calibrate.clone();
            if let Some(path) = &cli.dart_calibrate_file {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("lecture {}", path.display()))?;
                let lines = text
                    .lines()
                    .filter(|l| !l.trim().is_empty() && !l.starts_with('#'));
                list.extend(lines.map(str::to_string));
            }
            witnesses = Some(list);
        }
        let options = parser::dart_snapshot::DartOptions {
            max_rows: cli
                .dart_max_rows
                .unwrap_or(parser::dart_snapshot::DEFAULT_MAX_ROWS),
            witnesses,
        };
        let elf = input
            .as_path()
            .filter(|p| parser::native_static::is_elf_file(p));
        let report = match elf {
            Some(elf) => parser::dart_snapshot::analyze_elf_file(elf, &options)?,
            None => parser::dart_snapshot::analyze_apk(input, splits, &options)?,
        };
        if cli.format.wants_text() {
            print_dart_snapshot(&report);
        }
        if cli.format.wants_json() {
            emit_json(&report, cli.json_out.as_deref())?;
        }
        return Ok(());
    }

    // Sortie rapide : points d'entrée dynamiques. Ne charge ni le catalogue
    // MITRE ni le moteur de règles — deux passages sur les classes*.dex.
    // Fonctionne en single (APK en argument) comme en bulk (--bulk DIR).
    if cli.dyn_entrypoints {
        reject_format(
            "--dyn-entrypoints",
            cli.format,
            "la sortie est un flux TSV à en-tête, fait pour être filtré ou joint en aval ; \
             pour du JSON sur le graphe d'appel, utiliser --orphan-audit",
        )?;
        let apks: Vec<PathBuf> = match (&cli.apk, &cli.bulk) {
            (Some(apk), None) => vec![apk.clone()],
            (None, Some(dir)) => {
                let found = parser::dyn_entrypoints::collect_inputs(dir, cli.recursive)?;
                if found.is_empty() {
                    bail!("aucun APK ni DEX trouvé dans {}", dir.display());
                }
                found
            }
            _ => bail!("--dyn-entrypoints requiert soit un APK ou un DEX, soit --bulk DIR"),
        };

        // Traitement séquentiel : la sortie est un flux TSV ordonné, destiné à
        // être filtré (`awk`, `sort`). Du parallélisme entrelacerait les lignes
        // pour un gain négligeable sur un corpus de quelques dizaines d'APK.
        println!("{DYN_ENTRYPOINTS_HEADER}");
        for apk in &apks {
            let sample = apk
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "unknown".into());

            // Un DEX malformé peut faire paniquer le crate : on isole pour qu'un
            // échantillon pourri ne tue pas le lot.
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let input = resolve_item(apk, resolved.as_ref())?;
                parser::dyn_entrypoints::extract_any(input.source())
            }));
            let report = match outcome {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    eprintln!("[FAIL]  {sample} — {e:#}");
                    continue;
                }
                Err(_) => {
                    eprintln!("[PANIC] {sample} — parsing abandonné");
                    continue;
                }
            };

            print!("{}", dyn_entrypoints_tsv(&sample, &report));
            eprintln!(
                "[OK]    {sample} — {} resolus ({} classes distinctes), {} non resolus",
                report.entrypoints.len(),
                report.classes().len(),
                report.unresolved.len()
            );
        }
        return Ok(());
    }

    // Sortie rapide : mesure de provenance des cibles de réflexion. Même routage
    // APK/DEX que --dyn-entrypoints, même traitement séquentiel (flux TSV).
    if cli.reflection_inputs {
        reject_format(
            "--reflection-inputs",
            cli.format,
            "la sortie est un TSV déjà agrégé (sample, category, count), à joindre en aval",
        )?;
        let inputs: Vec<PathBuf> = match (&cli.apk, &cli.bulk) {
            (Some(apk), None) => vec![apk.clone()],
            (None, Some(dir)) => {
                let found = parser::dyn_entrypoints::collect_inputs(dir, cli.recursive)?;
                if found.is_empty() {
                    bail!("aucun APK ni DEX trouvé dans {}", dir.display());
                }
                found
            }
            _ => bail!("--reflection-inputs requiert soit un APK ou un DEX, soit --bulk DIR"),
        };

        println!("sample\tcategory\tcount");
        for input in &inputs {
            let sample = input
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "unknown".into());

            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let input = resolve_item(input, resolved.as_ref())?;
                parser::reflection_inputs::extract_any(input.source())
            }));
            let report = match outcome {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    eprintln!("[FAIL]  {sample} — {e:#}");
                    continue;
                }
                Err(_) => {
                    eprintln!("[PANIC] {sample} — parsing abandonné");
                    continue;
                }
            };

            // Toutes les catégories, y compris à zéro : les colonnes restent
            // comparables d'un échantillon à l'autre.
            for c in parser::reflection_inputs::CATEGORIES {
                println!("{}\t{}\t{}", sample, c.as_str(), report.count(*c));
            }
            eprintln!("[OK]    {sample} — {} sites de réflexion", report.total());
        }
        return Ok(());
    }

    // Sortie rapide : audit d'orphelins. Ne charge pas le catalogue MITRE.
    // Construit le graphe (parse_apk), puis mesure les méthodes hors R(M) à
    // trois étages de racines : manifest -> +dynamiques -> +handlers UI. La
    // courbe de saturation dit ce qui reste vraiment orphelin (le résidu), par
    // opposition à ce qui n'était qu'une racine non semée.
    if cli.orphan_audit {
        // Mode bulk : une ligne CSV (ou JSON) par échantillon = la table de corpus.
        if let Some(dir) = &cli.bulk {
            setup_jobs(cli.jobs)?;
            return bulk::run_orphan_audit(dir, &bulk_options(&cli));
        }
        let Some(apk) = src else {
            bail!("--orphan-audit requiert un APK ou un DEX brut (mode single) ou --bulk <DIR>");
        };
        check_json_dest(cli.format, cli.json_out.as_deref())?;

        let parsed = parser::parse_any(apk, splits)?;
        let cg = &parsed.call_graph;
        let roots = bulk::build_orphan_roots(apk, &parsed)?;
        let bulk::OrphanRoots {
            mode,
            base,
            with_dyn,
            with_ui,
            all,
        } = &roots;

        let report = cg.orphan_audit(all, "loadLibrary");

        if cli.format.wants_json() {
            // Le rapport seul ne dit pas sous quel régime il a été mesuré : on
            // l'enveloppe avec le régime et les quatre étages de racines.
            let payload = serde_json::json!({
                "roots_mode": mode.as_str(),
                "roots_manifest": base.len(),
                "roots_dyn": with_dyn.len(),
                "roots_ui": with_ui.len(),
                "roots_clinit": all.len(),
                "report": report,
            });
            emit_json(&payload, cli.json_out.as_deref())?;
        }
        if cli.format.wants_text() {
            let n_manifest = cg.reachable_set(base).len();
            let n_dyn = cg.reachable_set(with_dyn).len();
            let n_ui = cg.reachable_set(with_ui).len();
            println!("== Audit d'orphelins ==\n");
            println!("Nœuds du graphe        {}", report.total_nodes);
            println!(
                "Régime de racines      {}{}",
                mode.as_str(),
                match mode {
                    bulk::RootsMode::Manifest => "",
                    bulk::RootsMode::Heuristic =>
                        "  (pas de composant déclaré : tout callback de cycle de vie \
est racine — ne pas comparer à une mesure `manifest`)",
                }
            );
            // L'étage 1 porte le nom du régime : `manifest=` ou `heuristic=`.
            let l1 = mode.as_str();
            println!(
                "Racines        {l1}={}  +dyn={}  +ui={}  +clinit={}",
                base.len(),
                with_dyn.len(),
                with_ui.len(),
                all.len()
            );
            println!(
                "Atteignables   {l1}={}  +dyn={}  +ui={}  +clinit={}   (orphelins finaux {})",
                n_manifest, n_dyn, n_ui, report.reachable, report.orphan
            );
            println!(
                "\nÎlots orphelins : {} (franchissement en tête, puis taille)",
                report.islands.len()
            );
            for isl in report.islands.iter().take(40) {
                let tag = if isl.touches_crossing {
                    "  ⚠ loadLibrary"
                } else {
                    ""
                };
                let pct = (100 * isl.author_nodes).checked_div(isl.size).unwrap_or(0);
                println!(
                    "  taille {:>5}  {pct:>3}% auteur  {} racine(s) de degré entrant nul{}",
                    isl.size,
                    isl.roots.len(),
                    tag
                );
                if !isl.prefix_histogram.is_empty() {
                    let top: Vec<String> = isl
                        .prefix_histogram
                        .iter()
                        .take(5)
                        .map(|(pkg, n)| format!("{pkg} ({n})"))
                        .collect();
                    let reste = isl.prefix_histogram.len().saturating_sub(5);
                    let suite = if reste > 0 {
                        format!("  … +{reste} préfixes")
                    } else {
                        String::new()
                    };
                    println!("           paquets  {}{}", top.join("   "), suite);
                }
                for r in isl.roots.iter().take(5) {
                    println!("           {r}");
                }
                if isl.roots.len() > 5 {
                    println!("           … +{} autres", isl.roots.len() - 5);
                }
            }
            println!("\n(atteignabilité dirigée ; les orphelins restants après +clinit sont le résidu interprétable)");
        }
        return Ok(());
    }

    // Sortie rapide : sonde d'une API contre le graphe. Même construction de
    // racines que --orphan-audit, mais on interroge une API précise (est-elle un
    // nœud ? atteignable ? par quels chemins ?).
    if let Some(api) = &cli.probe {
        reject_format(
            "--probe",
            cli.format,
            "cette sonde rend un verdict et ses chemins en texte ; pour du JSON sur le graphe, \
             utiliser --orphan-audit --format json",
        )?;
        let Some(apk) = src else {
            bail!("--probe requiert un APK ou un DEX brut (mode single)");
        };
        let parsed = parser::parse_any(apk, splits)?;
        let cg = &parsed.call_graph;

        let roots = bulk::build_orphan_roots(apk, &parsed)?;
        let eps = &roots.all;

        let is_node = cg.has_api(api);
        let reach = cg.reachability(api, eps);

        println!("== Sonde : {api} ==\n");
        println!(
            "nœud du graphe   {}",
            if is_node {
                "oui"
            } else {
                "NON (absente du CFG : pas d'arête vers cette API)"
            }
        );
        println!(
            "atteignable      {}",
            if reach.reachable { "oui" } else { "non" }
        );
        println!("racines          {} ({})", eps.len(), roots.mode.as_str());
        if reach.paths.is_empty() {
            println!("\naucun chemin depuis une racine.");
        } else {
            println!("\nchemins ({}) :", reach.paths.len());
            for (i, p) in reach.paths.iter().take(10).enumerate() {
                println!("  [{i}] {}", p.join("  ->  "));
            }
        }
        return Ok(());
    }

    // Sortie rapide : tranche du graphe d'appel autour d'une méthode. Mêmes
    // racines que --orphan-audit ; ne charge pas le catalogue MITRE.
    if let Some(method) = &cli.callgraph {
        if cli.legend {
            println!("{}", callgraph::legend());
            return Ok(());
        }
        if cli.bulk.is_some() {
            bail!(
                "--callgraph est un mode single : il interroge UNE méthode d'UN échantillon. \
                 Retirer --bulk et passer l'APK ou le DEX en argument"
            );
        }
        if cli.format == Format::Csv {
            bail!("--format csv n'existe pas pour --callgraph : passer --format json ou both");
        }
        let Some(method) = method else {
            bail!(
                "--callgraph requiert une méthode, `Lcom/x/Y;->nom(desc)ret` ou \
                 `Lcom/x/Y;->nom` (ou --callgraph --legend)"
            );
        };
        check_json_dest(cli.format, cli.json_out.as_deref())?;
        let Some(input) = resolved.as_ref() else {
            bail!("--callgraph requiert un APK ou un DEX brut en argument (mode single)");
        };
        let query = callgraph::MethodQuery::parse(method)?;
        let params = callgraph::SliceParams {
            depth: cli.callgraph_depth.unwrap_or(2),
            direction: cli
                .callgraph_direction
                .unwrap_or(CallgraphDirection::Both)
                .to_slice(),
            max_nodes: cli.callgraph_max_nodes.unwrap_or(500),
        };

        let parsed = parser::parse_any(input.source(), input.splits())?;
        let roots = bulk::build_orphan_roots(input.source(), &parsed)?;
        let sha256 = match input.xapk() {
            Some(x) => x.sha256.clone(),
            None => input.source().sha256()?,
        };
        let info = callgraph::InputInfo {
            path: input.origin().display().to_string(),
            sha256,
            container: input.container(),
        };
        let report = callgraph::build(&parsed, &roots, method, &query, params, info);

        if !report.target.found {
            eprintln!("{}", callgraph::not_found_message(&report));
        }
        if cli.format.wants_json() {
            emit_json(&report, cli.json_out.as_deref())?;
        }
        if cli.format.wants_text() {
            print!("{}", callgraph::render_text(&report));
        }
        return Ok(());
    }

    // Fast exit: sites referencing a method or a string, every DEX read. No
    // MITRE catalogue, no rule engine.
    if cli.dex_xrefs {
        use parser::dex_xrefs;
        if cli.legend {
            println!("{}", dex_xrefs::legend());
            return Ok(());
        }
        if cli.bulk.is_some() {
            bail!("--dex-xrefs is a single mode: drop --bulk, pass the APK or DEX as argument");
        }
        if cli.format == Format::Csv {
            bail!("--format csv does not exist for --dex-xrefs: pass --format json or both");
        }
        check_json_dest(cli.format, cli.json_out.as_deref())?;
        let mut options = dex_xrefs::DexXrefsOptions::default();
        for text in &cli.dex_xrefs_method {
            match dex_xrefs::parse_method_target(text) {
                Ok(target) => options.methods.push(target),
                Err(why) => bail!("--dex-xrefs-method: {why}"),
            }
        }
        match dex_xrefs::parse_string_targets(&cli.dex_xrefs_string) {
            Ok(strings) => options.strings = strings,
            Err(why) => bail!("--dex-xrefs-string: {why}"),
        }
        if options.methods.is_empty() && options.strings.is_empty() {
            bail!(
                "--dex-xrefs requires at least one target: --dex-xrefs-method \
                 <Lcls;->name[(params)return]> or --dex-xrefs-string <substring> \
                 (or --dex-xrefs --legend)"
            );
        }
        options.hierarchy = cli.dex_xrefs_hierarchy;
        if let Some(max) = cli.dex_xrefs_max {
            options.max = max;
        }
        let Some(input) = src else {
            bail!("--dex-xrefs requires an APK or a raw DEX as argument (single mode)");
        };
        let report = dex_xrefs::run(input, &options)?;
        if cli.format.wants_text() {
            print!("{}", dex_xrefs::render(&report));
        }
        if cli.format.wants_json() {
            emit_json(&report, cli.json_out.as_deref())?;
        }
        let total: usize = report.targets.iter().map(|t| t.refs_total).sum();
        eprintln!(
            "[OK]    {total} reference(s) over {} target(s), {} DEX read",
            report.targets.len(),
            report.dexes.len()
        );
        return Ok(());
    }

    // Sortie rapide : surface d'API déclarée par les annotations. Ne charge ni
    // catalogue MITRE ni moteur de règles, et ne décode AUCUNE instruction :
    // une passe sur les class_def pour lire les annotation_directory_item.
    if cli.api_surface {
        if cli.legend {
            println!("{}", parser::api_surface::legend());
            return Ok(());
        }
        if cli.format == Format::Csv {
            bail!(
                "--format csv n'existe pas pour --api-surface : la sortie texte est déjà un TSV \
                 plat, utiliser text (par défaut) ou json"
            );
        }
        check_json_dest(cli.format, cli.json_out.as_deref())?;

        let inputs: Vec<PathBuf> = match (&cli.apk, &cli.bulk) {
            (Some(apk), None) => vec![apk.clone()],
            (None, Some(dir)) => {
                let found = parser::dyn_entrypoints::collect_inputs(dir, cli.recursive)?;
                if found.is_empty() {
                    bail!("aucun APK ni DEX trouvé dans {}", dir.display());
                }
                found
            }
            _ => bail!("--api-surface requiert soit un APK ou un DEX, soit --bulk DIR"),
        };

        if cli.format.wants_text() {
            println!("sample\tniveau\tclasse\tmembre\tcle\tvaleur\tdetail");
        }
        let mut reports = Vec::new();
        for input in &inputs {
            let sample = input
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "unknown".into());

            // Un DEX malformé peut faire paniquer le crate : on isole pour
            // qu'un échantillon pourri ne tue pas le lot.
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let input = resolve_item(input, resolved.as_ref())?;
                parser::api_surface::scan_any(input.source())
            }));
            let report = match outcome {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    eprintln!("[FAIL]  {sample} — {e:#}");
                    continue;
                }
                Err(_) => {
                    eprintln!("[PANIC] {sample} — parsing abandonné");
                    continue;
                }
            };

            if cli.format.wants_text() {
                for r in &report.routes {
                    println!(
                        "{}\troute\t{}\t{}\t{}\t{}\t{}",
                        sample,
                        r.class,
                        r.method,
                        r.verb.as_deref().unwrap_or(""),
                        r.path.as_deref().unwrap_or(""),
                        parser::api_surface::route_detail(r)
                    );
                }
                for f in &report.fields {
                    println!(
                        "{}\tchamp\t{}\t{}\tSerializedName\t{}\t{}",
                        sample,
                        f.class,
                        f.field,
                        f.serialized,
                        parser::api_surface::field_detail(f)
                    );
                }
            }

            let s = &report.stats;
            eprintln!(
                "[API]   {sample} — {} classes, {} annotees, {} annotations ; {} routes \
                 ({} sans_gabarit), {} params_seuls, {} params, {} champs ; {} autres, \
                 {} directory_ko, {} orphelines, {} index_hors_plage",
                s.classes,
                s.annotated_classes,
                s.annotations_seen,
                s.routes,
                s.routes_without_path,
                s.params_only_methods,
                s.params_recognized,
                s.serialized_fields,
                s.other_annotations,
                s.directory_failures,
                s.orphan_method_annotations,
                s.param_index_mismatch
            );
            reports.push((sample, report));
        }

        if cli.format.wants_json() {
            // Une entrée par échantillon : le mode bulk et le mode single
            // rendent la même forme, seule la longueur change.
            let json: Vec<_> = reports
                .iter()
                .map(|(sample, r)| serde_json::json!({ "sample": sample, "report": r }))
                .collect();
            emit_json(&json, cli.json_out.as_deref())?;
        }
        return Ok(());
    }

    // Sortie rapide : chaines litterales du pool DEX. Single ou bulk, APK ou DEX.
    if let Some(motifs) = &cli.strings {
        reject_format(
            "--strings",
            cli.format,
            "le pool est un TSV à en-tête (sample, motif, chaine), à joindre en aval ; pour \
             comparer deux pools en JSON, utiliser --diff-strings",
        )?;
        let inputs: Vec<PathBuf> = match (&cli.apk, &cli.bulk) {
            (Some(apk), None) => vec![apk.clone()],
            (None, Some(dir)) => {
                let found = parser::dyn_entrypoints::collect_inputs(dir, cli.recursive)?;
                if found.is_empty() {
                    bail!("aucun APK ni DEX trouvé dans {}", dir.display());
                }
                found
            }
            _ => bail!("--strings requiert soit un APK ou un DEX, soit --bulk DIR"),
        };

        // Motifs normalisés une fois pour toutes : la comparaison est
        // insensible à la casse, car les constantes hexadécimales du corpus
        // apparaissent tantôt en majuscules tantôt en minuscules.
        let needles: Vec<(String, String)> = motifs
            .iter()
            .map(|m| (m.clone(), m.to_lowercase()))
            .collect();

        println!("sample\tmotif\tchaine");
        for input in &inputs {
            let sample = input
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "unknown".into());

            let pool = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let input = resolve_item(input, resolved.as_ref())?;
                parser::dex_strings::extract_any(input.source())
            })) {
                Ok(Ok(p)) => p,
                Ok(Err(e)) => {
                    eprintln!("[FAIL]  {sample} — {e:#}");
                    continue;
                }
                Err(_) => {
                    eprintln!("[PANIC] {sample} — parsing abandonné");
                    continue;
                }
            };

            let mut hits = 0usize;
            for s in &pool.strings {
                if needles.is_empty() {
                    // Dump complet : les retours à la ligne casseraient le TSV.
                    println!("{}\t-\t{}", sample, s.replace(['\n', '\r', '\t'], " "));
                    hits += 1;
                    continue;
                }
                let lower = s.to_lowercase();
                for (motif, needle) in &needles {
                    if lower.contains(needle) {
                        println!(
                            "{}\t{}\t{}",
                            sample,
                            motif,
                            s.replace(['\n', '\r', '\t'], " ")
                        );
                        hits += 1;
                    }
                }
            }
            eprintln!(
                "[OK]    {sample} — {} chaines lues sur {} declarees, {} illisibles, {} correspondances",
                pool.strings.len(),
                pool.declared,
                pool.unreadable,
                hits
            );
        }
        return Ok(());
    }

    // Sortie rapide : table des ressources (resources.arsc) et jointure vers le
    // DEX. Ne charge ni catalogue MITRE ni moteur de règles. Une passe sur
    // l'archive pour la table, une seconde sur les classes*.dex pour la
    // jointure — cette dernière seulement si elle est demandée.
    if resource_mode {
        if cli.legend {
            println!("{}", parser::arsc::legend());
            println!("\n{}", parser::resource_xref::legend());
            return Ok(());
        }
        if cli.format == Format::Csv {
            bail!(
                "--format csv n'existe pas pour les sorties ressources : la table est \
                 déjà plate, utiliser text (TSV, par défaut) ou json"
            );
        }
        check_json_dest(cli.format, cli.json_out.as_deref())?;

        let mode = if cli.resource_xref {
            ResourceOutput::Xref
        } else if cli.resource_orphans {
            ResourceOutput::Orphans
        } else if let Some(types) = &cli.resources {
            ResourceOutput::Dump(types.clone())
        } else {
            ResourceOutput::Lookup {
                names: cli.resource.clone(),
                ids: cli.resource_id.clone(),
            }
        };

        // Un DEX brut n'a pas d'archive, donc pas de resources.arsc : seuls les
        // APK sont recevables ici, contrairement à --strings ou --orphan-audit.
        let (inputs, rejected, bulk_mode) = match (&cli.apk, &cli.bulk) {
            (Some(apk), None) => (vec![apk.clone()], Vec::new(), false),
            (None, Some(dir)) => {
                let found = bulk::collect_apks(dir, cli.recursive)?;
                if found.apks.is_empty() && found.rejected.is_empty() {
                    bail!("aucun APK trouvé dans {}", dir.display());
                }
                (found.apks, found.rejected, true)
            }
            _ => {
                bail!("les options --resource* requièrent soit un APK (single), soit --bulk <DIR>")
            }
        };

        run_resources(
            &inputs,
            &rejected,
            resolved.as_ref(),
            &mode,
            bulk_mode,
            cli.format,
            cli.json_out.as_deref(),
        )?;
        return Ok(());
    }

    // Sortie rapide : banc de fidélité de deux bundles. Ne lit que leurs JSON,
    // ni APK, ni catalogue MITRE, ni moteur de règles. Codes de sortie propres
    // au mode : 1 = dégradation, 2 = erreur d'usage.
    if let Some(pair) = &cli.bench_diff {
        if cli.legend {
            println!("{}", parser::decompile::legend());
            return Ok(());
        }
        if !matches!(cli.format, Format::Text | Format::Json) {
            eprintln!("[FAIL]  --bench-diff : --format text (défaut) ou json");
            std::process::exit(2);
        }
        let diff = match parser::fidelity::bench_diff(&pair[0], &pair[1]) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("[FAIL]  --bench-diff : {e:#}");
                std::process::exit(2);
            }
        };
        if diff.same_rev {
            eprintln!(
                "[AVERT] decompiler.rev identique des deux côtés ({}) : l'écart ne mesure pas \
                 un changement de décompilateur",
                diff.rev_a.as_deref().unwrap_or("inconnu")
            );
        }
        if cli.format == Format::Json {
            emit_json(&diff, cli.json_out.as_deref())?;
        } else {
            print!("{}", diff.render());
        }
        std::process::exit(diff.exit_code());
    }

    // Sortie rapide : diff sémantique de deux DEX/APK par empreinte d'opcodes.
    // Ne charge ni catalogue MITRE ni moteur de règles. L'appariement des
    // classes est nom-agnostique : com.dy↔com.duiyun et ProGuard sont absorbés.
    if let Some(pair) = &cli.diff_dex {
        if cli.legend {
            println!("{}", parser::diff_dex::legend());
            return Ok(());
        }
        check_json_dest(cli.format, cli.json_out.as_deref())?;
        let opts = parser::diff_dex::DiffOptions {
            include_prefixes: cli.diff_include.clone(),
            threshold: cli.diff_threshold,
            ngram: cli.diff_ngram,
            normalize: parse_substitutions(&cli.diff_normalize, "--diff-normalize")?,
        };
        let a = parser::xapk::resolve(&pair[0])?;
        let b = parser::xapk::resolve(&pair[1])?;
        let report = parser::diff_dex::run(a.source(), b.source(), &opts)?;
        if cli.format.wants_text() {
            print_diff_dex(&report);
        }
        if cli.format.wants_json() {
            emit_json(&report, cli.json_out.as_deref())?;
        }
        return Ok(());
    }

    // Sortie rapide : diff des pools de chaînes. Ferme l'angle mort des diffs
    // d'instructions sur les constantes `static final`.
    if let Some(pair) = &cli.diff_strings {
        use parser::diff_explain::ColorMode;

        if cli.legend {
            println!("{}", parser::diff_strings::legend());
            return Ok(());
        }
        let color = match cli.color.as_str() {
            "auto" => ColorMode::Auto,
            "always" => ColorMode::Always,
            "never" => ColorMode::Never,
            other => bail!("--color attend auto|always|never, reçu {other:?}"),
        };
        check_json_dest(cli.format, cli.json_out.as_deref())?;
        let opts = parser::diff_strings::StringDiffOptions {
            normalize: parse_substitutions(&cli.strings_normalize, "--strings-normalize")?,
            literals_only: cli.strings_literals,
            min_len: cli.strings_min_len,
            color,
            ..Default::default()
        };
        let a = parser::xapk::resolve(&pair[0])?;
        let b = parser::xapk::resolve(&pair[1])?;
        let report = parser::diff_strings::run(a.source(), b.source(), &opts)?;
        if cli.format.wants_text() {
            print!("{}", parser::diff_strings::render(&report, &opts));
        }
        if cli.format.wants_json() {
            emit_json(&report, cli.json_out.as_deref())?;
        }
        return Ok(());
    }

    // Sortie rapide : diff expliqué. Compare les OPÉRANDES des méthodes de même
    // empreinte — là où --diff-dex ne voit que la structure. En mémoire, donc
    // sans la dérive d'offsets qui pourrit un diff textuel de désassemblage.
    if let Some(pair) = &cli.diff_explain {
        use parser::diff_explain::ColorMode;

        if cli.legend {
            println!("{}", parser::diff_explain::legend());
            return Ok(());
        }
        let color = match cli.color.as_str() {
            "auto" => ColorMode::Auto,
            "always" => ColorMode::Always,
            "never" => ColorMode::Never,
            other => bail!("--color attend auto|always|never, reçu {other:?}"),
        };
        check_json_dest(cli.format, cli.json_out.as_deref())?;

        let opts = parser::diff_explain::ExplainOptions {
            include_prefixes: cli.explain_include.clone(),
            normalize: parse_substitutions(&cli.explain_normalize, "--explain-normalize")?,
            color,
            context: cli.explain_context,
            align_cap: cli.explain_align_cap,
            ..Default::default()
        };

        let a = parser::xapk::resolve(&pair[0])?;
        let b = parser::xapk::resolve(&pair[1])?;
        let report = parser::diff_explain::run(a.source(), b.source(), &opts)?;
        if cli.format.wants_text() {
            print!("{}", parser::diff_explain::render_report(&report, &opts));
        }
        if cli.format.wants_json() {
            emit_json(&report, cli.json_out.as_deref())?;
        }
        return Ok(());
    }

    // Sortie rapide : matrice de similarité sur un répertoire. Un parsing par
    // échantillon, puis des intersections d'ensembles — c'est ce qui rend le
    // tous-contre-tous tenable sur un corpus entier.
    if let Some(dir) = &cli.diff_matrix {
        use parser::diff_matrix::Metric;

        if cli.legend {
            println!("{}", parser::diff_matrix::legend());
            return Ok(());
        }
        let metric = match cli.matrix_metric.as_str() {
            "opcodes" => Metric::Opcodes,
            "strings" | "chaines" | "chaînes" => Metric::Strings,
            other => bail!("--matrix-metric attend opcodes|strings, reçu {other:?}"),
        };
        check_json_dest(cli.format, cli.json_out.as_deref())?;
        let opts = parser::diff_matrix::MatrixOptions {
            metric,
            normalize: parse_substitutions(&cli.matrix_normalize, "--matrix-normalize")?,
            threshold: cli.matrix_threshold,
            recursive: cli.recursive,
            top: cli.matrix_top,
        };
        let report = parser::diff_matrix::run(dir, &opts)?;
        if cli.format.wants_text() {
            print!("{}", parser::diff_matrix::render(&report, &opts));
        }
        if cli.format.wants_json() {
            emit_json(&report, cli.json_out.as_deref())?;
        }
        return Ok(());
    }

    // Sortie rapide : capacités par site d'appel, sur la sélection de --disasm.
    if let Some(patterns) = &cli.capabilities {
        if cli.legend {
            println!("{}", parser::capabilities::legend());
            return Ok(());
        }
        if cli.format == Format::Csv {
            bail!("--format csv n'existe pas pour --capabilities : passer --format json ou both");
        }
        check_json_dest(cli.format, cli.json_out.as_deref())?;
        let Some(input) = src else {
            bail!("--capabilities requiert un APK ou un DEX en argument (mode single)");
        };
        let report = parser::capabilities::run(input, patterns, &cli.capabilities_exclude)?;
        if cli.format.wants_text() {
            print!("{}", parser::capabilities::render(&report));
        }
        if cli.format.wants_json() {
            emit_json(&report.capabilities, cli.json_out.as_deref())?;
        }
        eprintln!(
            "[OK]    {} classe(s) retenue(s), dont {} exclue(s) comme bibliothèque",
            report.selected, report.excluded
        );
        return Ok(());
    }

    // Sortie rapide : désassemblage lisible d'une sélection de classes. Ne
    // charge ni catalogue MITRE ni moteur de règles. Mode single uniquement :
    // la sortie est destinée à être diffée, un fichier par binaire.
    if let Some(patterns) = &cli.disasm {
        if cli.legend {
            println!("{}", parser::disasm::legend());
            return Ok(());
        }
        reject_format(
            "--disasm",
            cli.format,
            "le désassemblage est du texte, fait pour être lu et diffé tel quel ; pour une \
             comparaison structurée, utiliser --diff-explain (opérandes résolues) ou \
             --diff-dex (empreintes d'opcodes), qui ont tous deux --format json",
        )?;
        let Some(input) = src else {
            bail!("--disasm requiert un APK ou un DEX en argument (mode single)");
        };

        // `DEPUIS=VERS` : on découpe sur le PREMIER `=` seulement, pour ne pas
        // casser un motif qui en contiendrait un.
        let normalize = parse_substitutions(&cli.disasm_normalize, "--disasm-normalize")?;

        let opts = parser::disasm::DisasmOptions {
            patterns: patterns.clone(),
            normalize,
        };
        let report = parser::disasm::run(input, &opts)?;
        print!("{}", parser::disasm::render(&report));
        eprintln!(
            "[OK]    {} classe(s) désassemblée(s) sur {} lues",
            report.classes.len(),
            report.scanned
        );
        return Ok(());
    }

    // Sortie rapide : Java des classes sélectionnées, même sélection que
    // --disasm. Ni catalogue MITRE ni moteur de règles.
    if let Some(patterns) = &cli.decompile {
        if cli.legend {
            println!("{}", parser::decompile::legend());
            return Ok(());
        }
        reject_format(
            "--decompile",
            cli.format,
            "le Java est du texte ; pour une sortie structurée par méthode, utiliser \
             --bundle <OUT>",
        )?;
        let Some(input) = src else {
            bail!("--decompile requiert un APK ou un DEX en argument (mode single)");
        };
        let report = parser::decompile::decompile_matching(input, patterns)?;
        print!("{}", parser::decompile::render(&report));
        eprintln!(
            "[OK]    {} classe(s) décompilée(s) sur {} lues, {} en repli méthode par méthode",
            report.classes.len(),
            report.scanned,
            report
                .classes
                .iter()
                .filter(|c| c.fallback.is_some())
                .count()
        );
        return Ok(());
    }

    // Bundle d'un échantillon. Charge le moteur de règles pour rules.json ; une
    // partie en échec n'arrête pas le bundle, elle part dans errors.json.
    if let Some(out) = &cli.bundle {
        if cli.legend {
            println!("{}", parser::decompile::legend());
            return Ok(());
        }
        if matches!(cli.format, Format::Both | Format::Csv) {
            bail!(
                "le rapport de --bundle est du texte (défaut) ou du JSON : --format both et \
                 --format csv y sont sans effet, donc refusés plutôt qu'ignorés. Le bundle \
                 lui-même est une arborescence fixe, décrite par --bundle --legend"
            );
        }
        let Some(out) = out else {
            bail!("--bundle requiert un répertoire de sortie : drakkar <APK> --bundle <OUT>");
        };
        let Some(input) = &resolved else {
            bail!("--bundle requiert un APK ou un DEX en argument (mode single)");
        };
        setup_jobs(cli.jobs)?;
        return run_bundle(input, out, &cli);
    }

    // Sortie rapide : légende seule (aucun APK requis).
    if cli.legend {
        if cli.cert {
            println!("{}", parser::cert::legend());
        } else if cli.dating {
            println!("{}", parser::dating::legend());
        } else if cli.list_assets || cli.extract_assets.is_some() || cli.assets_fingerprint {
            println!("{}", parser::assets::legend());
        } else if !cli.extract_entry.is_empty() || cli.list_entries {
            println!("{}", parser::entry_extract::legend());
        } else if cli.enrich.is_some() {
            println!("{}", enrich::legend());
        } else {
            println!("{}", parser::manifest_info::legend());
        }
        return Ok(());
    }

    // Sortie rapide : enrichissement réseau. Ne lit aucun APK — il n'a besoin que
    // des SHA-256, produits par la passe --dating.
    if let Some(sources) = &cli.enrich {
        let sources = enrich::Source::parse_list(sources)?;
        let hashes = enrich::read_hashes(&cli.enrich_input)?;
        if hashes.is_empty() {
            bail!(
                "aucun SHA-256 lu depuis {} — attendu un CSV à colonne file_sha256, \
                 une liste d'un hachage par ligne, ou un répertoire de *.dating.json",
                cli.enrich_input.display()
            );
        }
        let opts = enrich::EnrichOptions {
            sources,
            cache_dir: cli.cache.clone(),
            rate_per_min: cli.rate,
            force: cli.force,
        };
        let rows = enrich::run(&hashes, &opts)?;

        if cli.format == Format::Json {
            emit_json(&rows, cli.json_out.as_deref())?;
        } else {
            print!("{}", enrich::to_csv(&rows));
        }
        return Ok(());
    }

    // Sortie rapide : inventaires manifest / signature / datation. Aucun DEX n'est
    // décompilé, le catalogue MITRE n'est pas chargé. Single (APK) ou bulk.
    if cli.manifest || cli.cert || cli.dating {
        let what = if cli.manifest {
            bulk::Inventory::Manifest
        } else if cli.cert {
            bulk::Inventory::Cert
        } else {
            bulk::Inventory::Dating
        };

        match (&resolved, &cli.bulk) {
            (Some(input), None) => {
                if cli.format == Format::Csv {
                    bail!("--format csv n'existe qu'en mode bulk (--bulk <DIR>)");
                }
                check_json_dest(cli.format, cli.json_out.as_deref())?;
                match what {
                    bulk::Inventory::Manifest => {
                        let report = input.manifest_report()?;
                        if cli.format.wants_text() {
                            print_manifest(&report);
                        }
                        if cli.format.wants_json() {
                            emit_json(&report, cli.json_out.as_deref())?;
                        }
                    }
                    bulk::Inventory::Cert => {
                        let report = input.cert_report()?;
                        if cli.format.wants_text() {
                            print_cert(&report);
                        }
                        if cli.format.wants_json() {
                            emit_json(&report, cli.json_out.as_deref())?;
                        }
                    }
                    bulk::Inventory::Dating => {
                        let report = input.dating_report()?;
                        if cli.format.wants_text() {
                            print_dating(&report);
                        }
                        if cli.format.wants_json() {
                            emit_json(&report, cli.json_out.as_deref())?;
                        }
                    }
                }
            }
            (None, Some(dir)) => {
                setup_jobs(cli.jobs)?;
                bulk::run_inventory(dir, what, &bulk_options(&cli))?;
            }
            _ => bail!("fournis un APK (single) ou --bulk <DIR> (répertoire)"),
        }
        return Ok(());
    }

    // Sortie rapide : inventaire / export des entrées assets/. Ni catalogue MITRE
    // ni moteur de règles — une seule passe sur l'archive. Single ou bulk.
    if assets_mode {
        reject_format(
            "--list-assets / --extract-assets / --assets-fingerprint",
            cli.format,
            "l'inventaire est un TSV à en-tête ; --extract-assets <DIR> écrit déjà un \
             assets.json structuré, plus un assets_index.json global en bulk",
        )?;
        // Les hashes sont validés AVANT toute lecture d'archive : un ensemble de
        // référence mal formé doit échouer tout de suite, pas au bout du lot.
        let hash_filter = parser::assets::build_hash_filter(
            &cli.assets_hash,
            cli.assets_hash_file.as_deref(),
            &cli.assets_hash_exclude,
            cli.assets_hash_exclude_file.as_deref(),
        )?;

        // Refusés plutôt qu'ignorés : l'empreinte porte sur l'ensemble complet
        // et n'honore pas ces filtres. Les accepter en silence laisserait croire
        // qu'elle décrit le sous-ensemble filtré.
        if cli.assets_fingerprint && hash_filter.is_some() {
            bail!(
                "--assets-fingerprint n'honore pas les filtres par hash : l'empreinte \
                 porte toujours sur la totalité des assets. Retirer --assets-hash* ou \
                 passer par --list-assets."
            );
        }
        let opts = parser::assets::AssetsOptions {
            include: cli.assets_include.clone(),
            max_size: cli.assets_max_size,
            hash_filter,
        };
        let (inputs, rejected, bulk_mode) = match (&cli.apk, &cli.bulk) {
            (Some(apk), None) => (vec![apk.clone()], Vec::new(), false),
            (None, Some(dir)) => {
                let found = bulk::collect_apks(dir, cli.recursive)?;
                if found.apks.is_empty() && found.rejected.is_empty() {
                    bail!("aucun APK trouvé dans {}", dir.display());
                }
                (found.apks, found.rejected, true)
            }
            _ => bail!(
                "--list-assets / --extract-assets / --assets-fingerprint requiert \
                 soit un APK (single), soit --bulk <DIR>"
            ),
        };
        let mode = if cli.assets_fingerprint {
            AssetsOutput::Fingerprint
        } else {
            AssetsOutput::Inventory
        };
        run_assets(
            &inputs,
            &rejected,
            resolved.as_ref(),
            &opts,
            cli.extract_assets.as_deref(),
            bulk_mode,
            mode,
        )?;
        return Ok(());
    }

    // Sortie rapide : extraction des .so natifs (lib/ ET hors-lib, ex. Jiagu
    // assets/libjiagu*.so) vers --out. Pas de moteur de règles ni de catalogue.
    if cli.extract_libs {
        reject_format(
            "--extract-libs",
            cli.format,
            "les bibliothèques sont écrites dans --out et récapitulées en texte ; il n'existe \
             pas de forme structurée de ce récapitulatif",
        )?;
        let Some(apk) = src else {
            bail!("--extract-libs requiert un APK (mode single)");
        };
        let extraction = parser::native_extract::extract_apk_file(apk, splits)?;
        print_and_dump_extract(&extraction, &cli.out)?;
        return Ok(());
    }

    // Sortie rapide : liste des entrées de l'archive. Rien n'est extrait.
    if cli.list_entries {
        reject_format(
            "--list-entries",
            cli.format,
            "la liste est un chemin par ligne, directement consommable ; pour des tailles, un \
             SHA-256 et un type reniflé, utiliser --list-assets",
        )?;
        let Some(apk) = &cli.apk else {
            bail!("--list-entries requiert un APK (mode single)");
        };
        for name in parser::entry_extract::list_entries(apk)? {
            println!("{name}");
        }
        return Ok(());
    }

    // Sortie rapide : extraction ciblée d'entrées par motif de chemin. Seules
    // les entrées demandées sont lues — l'archive n'est jamais déballée en
    // entier. Cas d'usage : APK de plugin embarqué (res/raw/plugin des
    // conteneurs DroidPlugin), payload d'un packer dans assets/.
    if !cli.extract_entry.is_empty() {
        reject_format(
            "--extract-entry",
            cli.format,
            "les entrées retenues sont écrites dans --out et récapitulées en texte, avec le \
             SHA-256 du contenu décompressé",
        )?;
        let Some(apk) = &cli.apk else {
            bail!("--extract-entry requiert un APK (mode single)");
        };
        let extraction = parser::entry_extract::extract_matching(apk, &cli.extract_entry)?;
        print_and_dump_entries(&extraction, &cli.out)?;
        return Ok(());
    }

    // Moteur de règles : chargé une seule fois, réutilisé en single comme en bulk.
    let engine = match &cli.rules {
        Some(dir) => Engine::load(dir)?,
        None => Engine::load_cached(cli.refresh)?,
    };

    match (src, &cli.bulk) {
        // ── Mode bulk : répertoire d'APK, parallèle ──
        (None, Some(dir)) => {
            setup_jobs(cli.jobs)?;
            bulk::run(dir, &engine, &bulk_options(&cli))?;
        }

        // ── Mode single : APK, JAR ou DEX brut, reconnu au contenu ──
        (Some(apk), None) => {
            reject_non_json_format(cli.format)?;
            // Pas parse_any : il refuse une archive dont le premier local header
            // est abîmé, que parse_apk ouvre par le lecteur tolérant.
            let parsed = match apk.sniff() {
                Some(parser::dyn_entrypoints::InputKind::Dex) => parser::parse_dex(apk)?,
                _ => parser::parse_apk(apk, splits)?,
            };
            let matches = engine.run(&parsed.features, &parsed.call_graph);

            if let Some(out) = &cli.export_graph {
                export::networkx::write(&parsed.call_graph, out)?;
            }

            println!("{}", serde_json::to_string_pretty(&matches)?);
        }

        (None, None) => bail!("fournis un APK (mode single) ou --bulk <DIR> (mode répertoire)"),
        // clap (conflicts_with) empêche déjà ce cas.
        (Some(_), Some(_)) => unreachable!("apk et --bulk sont mutuellement exclusifs"),
    }

    Ok(())
}

/// Affiche l'audit d'architecture native (mode `--native-arch`).
fn print_native_arch(s: &drakkar::parser::native_arch::NativeArchSummary) {
    use drakkar::parser::native_arch::Bits;

    println!("== Architecture native ==\n");
    println!("{}\n", drakkar::parser::native_arch::legend());

    if s.libs.is_empty() {
        println!("Aucune bibliothèque native (lib/*/*.so).");
        return;
    }

    println!("Libs :");
    for l in &s.libs {
        let bits = if l.bits == Bits::B64 {
            "64-bit"
        } else {
            "32-bit"
        };
        let flag = if l.abi_mismatch { "  ⚠ MISMATCH" } else { "" };
        println!(
            "  {:<40} {:<8} {}{}",
            l.location(),
            l.machine.label(),
            bits,
            flag
        );
    }

    println!("\nABIs : {}   (fat: {})", s.abis.join(", "), s.is_fat);

    println!("\nConventions d'appel (SE) :");
    for c in &s.calling_conventions {
        println!("  - {c}");
    }

    if !s.anomalies.is_empty() {
        println!("\nAnomalies :");
        for a in &s.anomalies {
            println!("  - {a}");
        }
    }
}

/// Affiche l'instantané Dart AOT (mode `--dart-snapshot`), valeurs des chaînes
/// exclues.
fn print_dart_snapshot(r: &drakkar::parser::dart_snapshot::DartSnapshotReport) {
    println!("== Instantané Dart AOT ==\n");
    println!("SHA-256   {}", r.sha256);
    println!("Légende   drakkar --dart-snapshot --legend\n");
    if r.libraries.is_empty() {
        println!("Aucun lib/*/libapp.so.");
    }
    let opt = |v: Option<u64>| v.map_or("null".to_string(), |v| format!("{v:#x}"));
    let zone = |z: &drakkar::parser::dart_snapshot::ZoneCount| match z.first_offset {
        Some(at) => format!("{} @{at:#x}", z.count),
        None => z.count.to_string(),
    };
    for lib in &r.libraries {
        match &lib.split {
            Some(split) => println!("{split}!{}  {}", lib.path, lib.sha256),
            None => println!("{}  {}", lib.path, lib.sha256),
        }
        if !lib.missing_symbols.is_empty() {
            println!("  symboles absents : {}", lib.missing_symbols.join(", "));
        }
        for s in &lib.sections {
            println!(
                "  [{}] {:<34} offset {}  vaddr {:#x}  size {}  section {}",
                s.blob_index.map_or("null".to_string(), |i| i.to_string()),
                s.symbol,
                opt(s.file_offset),
                s.vaddr,
                opt(s.size),
                s.elf_section.as_deref().unwrap_or("null")
            );
            if let Some(h) = &s.header {
                println!(
                    "    magic {} ({})  kind {}  length {}",
                    h.magic.as_deref().unwrap_or("null"),
                    if h.magic_ok { "ok" } else { "inattendu" },
                    h.kind.as_deref().unwrap_or("null"),
                    h.length.map_or("null".to_string(), |v| v.to_string())
                );
                println!(
                    "    version_hash {}  ({})",
                    h.version_hash.as_deref().unwrap_or("null"),
                    h.known_version.unwrap_or("version inconnue")
                );
                println!("    features {}", h.features.as_deref().unwrap_or("null"));
                let compressed = h
                    .compressed_pointers
                    .map_or("null".to_string(), |c| c.to_string());
                println!("    compressed_pointers {compressed}");
                if !h.errors.is_empty() {
                    println!("    erreurs {}", h.errors.join(", "));
                }
            }
            if let Some(span) = &s.serialized {
                println!(
                    "    serialized  {:#x}..{:#x}  ({} octets)",
                    span.start, span.end, span.size
                );
            }
            if let Some(image) = &s.data_image {
                println!(
                    "    data_image  {:#x}..{:#x}  ({} octets, fin {}, début aligné sur {} [{}])",
                    image.start,
                    image.end,
                    image.size,
                    image.end_bound,
                    image.start_alignment,
                    image.start_alignment_source
                );
            }
            let Some(scan) = &s.scan else {
                continue;
            };
            if let Some(cal) = &scan.calibration {
                println!(
                    "    calibration : {}{}",
                    cal.outcome,
                    cal.not_run_reason
                        .map_or(String::new(), |why| format!(" ({why})"))
                );
                println!("      zones : {}", cal.data_image_verdict.unwrap_or("null"));
                for w in &cal.witnesses {
                    let seen = w.occurrences.map_or("null".to_string(), |n| n.to_string());
                    let explained = if w.explained {
                        "expliqué"
                    } else {
                        "non expliqué"
                    };
                    println!(
                        "      {:?}  {}  occurrences {seen}  {explained}",
                        w.value, w.encoding
                    );
                    if let Some(z) = &w.zones {
                        println!(
                            "        serialized {}  data_image {}  outside {}",
                            zone(&z.serialized),
                            zone(&z.data_image),
                            zone(&z.outside)
                        );
                    }
                }
                for inferred in &cal.inferred {
                    println!("      disposition {:?}", inferred.layout);
                }
                if let Some(literal) = &cal.known_version_literal {
                    println!("{literal}");
                }
            }
            match (&scan.strings, scan.strings_unavailable) {
                (Some(strings), _) => {
                    let rejected: u64 = strings.rejected.values().sum();
                    println!(
                        "    chaînes (HEURISTIQUE) : {} retenues, {rejected} rejetées sur {} \
                         candidats",
                        strings.accepted, strings.candidates
                    );
                    println!(
                        "      disposition {}  borne {}  rendues {} / {}{}",
                        strings.layout_source,
                        strings.blob_bound,
                        strings.entries_returned,
                        strings.entries_total,
                        if strings.truncated {
                            " (coupé : --dart-max-rows)"
                        } else {
                            ""
                        }
                    );
                    for (reason, n) in &strings.rejected {
                        println!("      {reason:<20} {n}");
                    }
                }
                (None, why) => println!("    chaînes : null ({})", why.unwrap_or("null")),
            }
        }
        if let Some(why) = lib.strings_unavailable {
            println!("  chaînes : null ({why})");
        }
        for a in &lib.anomalies {
            println!("  ! {a}");
        }
        println!();
    }
    for e in &r.errors {
        println!("erreur  {e}");
    }
}

/// Affiche l'analyse native statique (mode `--native`). `full` : instructions
/// désassemblées (`--disasm-full`).
fn print_native(r: &drakkar::parser::native_static::NativeReport, full: bool) {
    println!("== Analyse native statique ==\n");
    let raw = r.elfs.iter().any(|e| e.origin == "raw");
    println!("{:<9} {}", if raw { "ELF" } else { "APK" }, r.sha256);
    println!("Légende   drakkar --native --legend");
    for source in &r.dex_sources {
        println!("DEX       {source}");
    }

    if r.elfs.is_empty() {
        println!("\nAucun ELF dans l'APK.");
    }
    for e in &r.elfs {
        print_native_elf(e, full);
    }

    println!("\nLiaison DEX ↔ natif (ELF de lib/ ou ELF brut seulement) :");
    if r.dex_sources.is_empty() {
        println!("  (aucun DEX : passer --native-dex <APK|DEX>)");
    } else if !r.dex_available {
        println!("  (aucune source DEX lisible : voir Non lu)");
    } else if r.binding.is_empty() {
        println!("  (aucune ligne)");
    }
    for b in &r.binding {
        println!("  {:<22} {}", b.status, b.java);
        if let (Some(elf), Some(sha256)) = (&b.elf, &b.elf_sha256) {
            let at = b.fn_offset.as_deref().unwrap_or("-");
            println!("                         {elf}  {sha256}  {at}");
        }
        if !b.candidates.is_empty() {
            let candidates = b.candidates.join(", ");
            println!("                         candidats : {candidates}");
        }
        if let (Some(by), Some(class)) = (b.disambiguated_by, &b.class) {
            println!("                         classe retenue ({by}) : {class}");
        }
    }

    let s = &r.summary;
    println!("\nSynthèse :");
    println!("  ELF                        {}", s.elf_count);
    println!("  méthodes natives du DEX    {}", s.native_methods_declared);
    println!("  static                     {}", s.bound_static);
    println!("  registered                 {}", s.bound_registered);
    println!("  registered_ambiguous       {}", s.ambiguous);
    println!("  declared_unbound           {}", s.unbound);
    println!("  native_unclaimed           {}", s.unclaimed);

    for l in &r.listings {
        println!("\nListing {}  {}-{} :", l.elf, l.start, l.end);
        for i in &l.instructions {
            let text = format!("{}  {}  {} {}", i.address, i.bytes, i.mnemonic, i.operands);
            match &i.comment {
                Some(comment) => println!("  {}  ; {comment}", text.trim_end()),
                None => println!("  {}", text.trim_end()),
            }
        }
    }

    for s in &r.symex {
        print_symex(s);
    }

    for x in &r.xrefs {
        print_xrefs(x);
    }

    for w in &r.words {
        print_words(w);
    }

    for v in &r.vtables {
        print_vtables(v);
    }

    for l in &r.labels {
        print_labels(l);
    }

    for f in &r.find {
        print_find(f);
    }

    for s in &r.slices {
        print_slice(s);
    }

    for g in &r.async_graph {
        print_async_graph(g);
    }

    for f in &r.fields {
        print_fields(f);
    }

    for v in &r.vcalls {
        print_vcalls(v);
    }

    if !r.errors.is_empty() {
        println!("\nNon lu ({}) :", r.errors.len());
        for err in &r.errors {
            println!("  - {err}");
        }
    }
}

fn print_native_elf(e: &drakkar::parser::native_static::ElfReport, full: bool) {
    let abi = e.declared_abi.as_deref().unwrap_or("-");
    let interp = e.interp.as_deref().unwrap_or("-");
    let init = e.init.as_deref().unwrap_or("-");
    let init_array = e.init_array_count;

    let (origin, size) = (e.origin, e.size);
    let (machine, bits, endian) = (&e.machine, e.bits, e.endian);
    let (elf_type, pie, stripped) = (e.elf_type, e.pie, e.stripped);

    match &e.split {
        Some(split) => println!("\n{split}!{}", e.path),
        None => println!("\n{}", e.path),
    }
    println!("  sha256        {}", e.sha256);
    println!("  origine       {origin}  abi {abi}  taille {size} o");
    println!("  machine       {machine}  {bits} bits  {endian}");
    println!("  type          {elf_type}  pie {pie}  stripped {stripped}  interp {interp}");
    if !e.needed.is_empty() {
        println!("  needed        {}", e.needed.join(", "));
    }
    if let Some(soname) = &e.soname {
        println!("  soname        {soname}");
    }
    println!("  init          DT_INIT {init}  init_array {init_array}");

    for (category, symbols) in e.imports.categories() {
        if !symbols.is_empty() {
            println!("  import {category:<14} {}", symbols.join(", "));
        }
    }
    let other = e.imports.other_count;
    let exports = e.exports_count;
    println!("  import other         {other}   exports {exports}");

    let jni = &e.jni;
    let onload = jni.jni_onload;
    let hint = jni.registernatives_string;
    let registration = jni.jni_registration;
    println!("  jni           JNI_OnLoad {onload}  RegisterNatives {hint}  {registration}");
    for x in &jni.static_exports {
        let args = x.signature.as_deref().unwrap_or("");
        println!("    {}  →  {}->{}{args}", x.symbol, x.class, x.method);
    }
    for t in &jni.registered {
        let (table, name, sig, at) = (&t.table_offset, &t.name, &t.signature, &t.fn_offset);
        let thumb = if t.thumb { "  thumb" } else { "" };
        println!("    table {table}  {name}{sig}  →  {at}{thumb}");
    }
    for u in &jni.swig_director_upcalls {
        let (table, name, sig) = (&u.table_offset, &u.name, &u.signature);
        println!("    swig  {table}  {name}{sig}  (upcall de director SWIG, pas native)");
    }

    for (category, bucket) in e.strings.categories() {
        if bucket.total == 0 {
            continue;
        }
        let total = bucket.total;
        println!("  chaînes {category:<14} {total}");
        for item in &bucket.items {
            println!("    {item}");
        }
    }
    if let Some(index) = &e.string_index {
        let mode = e.string_index_mode.unwrap_or("-");
        println!("  index des chaînes ({} ; balayage {mode})", index.len());
        for s in index {
            println!("    {}  {:?}", s.target, s.value);
            for r in &s.refs {
                let function = r.function.as_deref().unwrap_or("-");
                let source = r.function_source.unwrap_or("-");
                println!("      <- {}  fonction {function} ({source})", r.address);
            }
        }
    }

    println!("  sections ({})", e.sections.len());
    for s in &e.sections {
        let (name, size, flags, entropy) = (&s.name, s.size, &s.flags, s.entropy);
        println!("    {name:<24} {size:>10} {flags:<3} {entropy:.3}");
    }
    println!("  segments ({})", e.segments.len());
    for s in &e.segments {
        let (kind, flags, vaddr, size) = (&s.kind, &s.flags, &s.vaddr, s.size);
        println!("    {kind:<14} {flags} {vaddr:>12} {size:>10}");
    }

    if let Some(d) = &e.disasm {
        print_native_disasm(d, full);
    }

    if !e.anomalies.is_empty() {
        println!("  anomalies");
        for a in &e.anomalies {
            println!("    - {a}");
        }
    }
}

/// Un bloc par fonction désassemblée (`--native-disasm`), puis la synthèse de
/// l'ELF.
fn print_native_disasm(d: &drakkar::parser::native_static::ElfDisasm, full: bool) {
    println!("  désassemblage ({} fonctions)", d.functions.len());
    for f in &d.functions {
        let (address, origin, status) = (&f.address, f.origin, f.disasm_status);
        let count = f.instructions.len();
        println!("    {address}  {origin}  {status}  {count} instructions");
        if let Some(reason) = f.truncated_reason {
            println!("      tronquée : {reason}");
        }
        for c in &f.calls {
            let (kind, target) = (c.kind, c.target.as_deref().unwrap_or("?"));
            let name = match (&c.import, &c.symbol) {
                (Some(name), _) | (None, Some(name)) => name.as_str(),
                (None, None) => "",
            };
            let via = match &c.veneer {
                Some(veneer) => format!("  (veneer {veneer})"),
                None => String::new(),
            };
            println!("      call     {kind:<9} {target}  {name}{via}");
        }
        for j in &f.jni_calls {
            let (name, index, form) = (j.name, j.index, j.form);
            let class = j.class.as_deref().unwrap_or("");
            let method = j.method.as_deref().unwrap_or("");
            let signature = j.signature.as_deref().unwrap_or("");
            let reason = match j.unresolved_reason {
                Some(reason) => format!("  ({reason})"),
                None => String::new(),
            };
            println!("      jni      {name} #{index} {form}  {class} {method}{signature}{reason}");
        }
        for s in &f.string_refs {
            let (address, target, value) = (&s.address, &s.target, &s.value);
            println!("      chaîne   {address}  {target}  {value}");
        }
        for s in &f.syscalls {
            let number = s.number.map_or_else(|| "?".to_string(), |n| n.to_string());
            println!("      syscall  {}  {number}", s.address);
        }
        if full {
            for i in &f.instructions {
                let (address, bytes) = (&i.address, &i.bytes);
                let (mnemonic, operands) = (&i.mnemonic, &i.operands);
                println!("      {address}  {bytes:<20} {mnemonic} {operands}");
            }
        }
    }
    for m in &d.upcalls {
        let (class, name, signature) = (&m.class, &m.name, &m.signature);
        println!("    upcall           {class}->{name}{signature}");
    }
    for m in &d.registered_by_code {
        let (class, name, signature) = (&m.class, &m.name, &m.signature);
        println!("    RegisterNatives  {class}->{name}{signature}");
    }
    for (category, names) in &d.imports_called {
        let names = names.join(", ");
        println!("    import appelé {category:<14} {names}");
    }
}

/// Réglages de `--native-symex` ; `functions` : nombre de --native-symex.
fn symex_options(cli: &Cli, functions: usize) -> Result<parser::native_static::SymexOptions> {
    use parser::native_static::{
        parse_symex_address, parse_symex_peek, SymexOptions, MAX_SYMEX_DEPTH,
    };
    let mut options = SymexOptions::default();
    if functions == 0 {
        return Ok(options);
    }
    if cli.native_symex_watch.is_empty() {
        bail!("--native-symex requiert --native-symex-watch <adresse>[,<adresse>…]");
    }
    for text in &cli.native_symex_watch {
        match parse_symex_address(text) {
            Ok(at) if options.watch.contains(&at) => {}
            Ok(at) => options.watch.push(at),
            Err(why) => bail!("--native-symex-watch : {why}"),
        }
    }
    if let Some(text) = &cli.native_symex_entry {
        if functions != 1 {
            bail!("--native-symex-entry ne vaut que pour une seule --native-symex");
        }
        match parse_symex_address(text) {
            Ok(at) => options.entry = Some(at),
            Err(why) => bail!("--native-symex-entry : {why}"),
        }
    }
    if let Some(depth) = cli.native_symex_depth {
        if depth > MAX_SYMEX_DEPTH {
            bail!("--native-symex-depth vaut au plus {MAX_SYMEX_DEPTH}");
        }
        options.depth = depth;
    }
    if let Some(max_insns) = cli.native_symex_max_insns {
        if max_insns == 0 {
            bail!("--native-symex-max-insns doit valoir au moins 1");
        }
        options.max_insns = max_insns;
    }
    if let Some(max_paths) = cli.native_symex_max_paths {
        if max_paths == 0 {
            bail!("--native-symex-max-paths doit valoir au moins 1");
        }
        options.max_paths = max_paths;
    }
    if let Some(fragment_max) = cli.native_symex_fragment_max {
        options.fragment_max = fragment_max;
    }
    if let Some(callee_forks) = cli.native_symex_callee_forks {
        options.callee_forks = callee_forks;
    }
    if let Some(refine) = cli.native_symex_refine {
        options.refine = refine;
    }
    for text in &cli.native_symex_follow {
        match parse_symex_address(text) {
            Ok(at) if options.follow.contains(&at) => {}
            Ok(at) => options.follow.push(at),
            Err(why) => bail!("--native-symex-follow : {why}"),
        }
    }
    options.directed = !cli.native_symex_undirected;
    for text in &cli.native_symex_peek {
        match parse_symex_peek(text, &options.watch) {
            Ok(peek) => options.peek.push(peek),
            Err(why) => bail!("--native-symex-peek : {why}"),
        }
    }
    Ok(options)
}

fn print_xrefs(x: &drakkar::parser::native_static::XrefReport) {
    let function = |f: &drakkar::parser::native_static::XrefFunction| {
        let end = f.fn_end.as_deref().unwrap_or("?");
        format!("{}-{end} ({})", f.fn_start, f.bound)
    };
    let section = x.section.as_deref().unwrap_or("-");
    let target_function = x.function.as_ref().map_or_else(|| "-".into(), function);
    println!(
        "\nXrefs {}  cible {}  section {section}  fonction {target_function} :",
        x.elf, x.target
    );
    let header = |name: &str, total: usize, truncated: bool| {
        let suffix = if truncated { " (tronqué)" } else { "" };
        println!("  {name}  {total}{suffix}");
    };
    header("code_refs", x.code_refs.total, x.code_refs.truncated);
    for r in &x.code_refs.items {
        println!(
            "    {}  {}  {}  fonction {}",
            r.insn_addr,
            r.kind,
            r.mnemonic,
            function(&r.function)
        );
    }
    header("addr_refs", x.addr_refs.total, x.addr_refs.truncated);
    for r in &x.addr_refs.items {
        let adrp = r.adrp_addr.as_deref().unwrap_or("-");
        println!(
            "    {}  {}  adrp {adrp}  fonction {}",
            r.insn_addr,
            r.kind,
            function(&r.function)
        );
    }
    header("data_refs", x.data_refs.total, x.data_refs.truncated);
    for r in &x.data_refs.items {
        let section = r.section.as_deref().unwrap_or("-");
        println!(
            "    {}  section {section}  relocated {}",
            r.vaddr, r.relocated
        );
    }
}

/// Une ligne par plage de `--native-words`, puis une par mot.
fn print_words(w: &drakkar::parser::native_static::WordsReport) {
    let (elf, start, count) = (&w.elf, &w.start, w.count);
    let mut header = format!("\nWords {elf}  début {start}  {count} mots");
    if let (true, Some(size), Some(align)) = (w.vtable_like, &w.size, &w.align) {
        header.push_str(&format!("  vtable_like (size {size}, align {align})"));
    }
    println!("{header} :");
    for word in &w.items {
        let (offset, vaddr) = (&word.offset, &word.vaddr);
        let section = word.section.as_deref().unwrap_or("-");
        let raw = word.raw.as_deref().unwrap_or("-");
        let mut line = format!("    +{offset}  {vaddr}  {section}  raw {raw}");
        if let Some(value) = &word.value {
            let relocated = if word.relocated { " (relogé)" } else { "" };
            line.push_str(&format!("  value {value}{relocated}"));
        }
        line.push_str(&format!("  {}", word.kind));
        if let Some(f) = &word.function {
            let end = f.fn_end.as_deref().unwrap_or("?");
            line.push_str(&format!("  fonction {}-{end} ({})", f.fn_start, f.bound));
        }
        if word.at_start == Some(true) {
            line.push_str("  début");
        }
        if let Some(target) = &word.target_section {
            line.push_str(&format!("  vers {target}"));
        }
        if let Some(text) = &word.text {
            let truncated = word.text_truncated == Some(true);
            let more = if truncated { "…" } else { "" };
            line.push_str(&format!("  {text:?}{more}"));
        }
        println!("{line}");
    }
}

fn vtables_options(cli: &Cli) -> Result<Option<parser::native_static::VtablesOptions>> {
    use parser::native_static::{
        parse_vtables_addresses, parse_vtables_elf, parse_vtables_number, parse_vtables_slot,
        VtablesOptions,
    };
    let Some(spec) = &cli.native_vtables else {
        return Ok(None);
    };
    let mut options = VtablesOptions::default();
    match parse_vtables_elf(spec) {
        Ok(elf) => options.elf = elf,
        Err(why) => bail!("--native-vtables {spec:?} : {why}"),
    }
    match parse_vtables_addresses(&cli.native_vtables_fn) {
        Ok(functions) => options.functions = functions,
        Err(why) => bail!("--native-vtables-fn : {why}"),
    }
    match parse_vtables_addresses(&cli.native_vtables_at) {
        Ok(at) => options.at = at,
        Err(why) => bail!("--native-vtables-at : {why}"),
    }
    if let Some(text) = &cli.native_vtables_slot {
        match parse_vtables_slot(text) {
            Ok(slot) => options.slot = Some(slot),
            Err(why) => bail!("--native-vtables-slot : {why}"),
        }
    }
    if let Some(text) = &cli.native_vtables_size {
        match parse_vtables_number(text) {
            Ok(size) => options.size = Some(size),
            Err(why) => bail!("--native-vtables-size : {why}"),
        }
    }
    if let Some(max) = cli.native_vtables_max {
        options.max = max;
    }
    options.refs = cli.native_vtables_refs;
    Ok(Some(options))
}

fn labels_options(cli: &Cli) -> Result<Option<parser::native_static::LabelsOptions>> {
    use parser::native_static::{
        parse_labels_patterns, parse_vtables_addresses, parse_vtables_elf, LabelsOptions,
    };
    let Some(spec) = &cli.native_labels else {
        return Ok(None);
    };
    let mut options = LabelsOptions::default();
    match parse_vtables_elf(spec) {
        Ok(elf) => options.elf = elf,
        Err(why) => bail!("--native-labels {spec:?} : {why}"),
    }
    match parse_vtables_addresses(&cli.native_labels_fn) {
        Ok(functions) => options.functions = functions,
        Err(why) => bail!("--native-labels-fn : {why}"),
    }
    match parse_labels_patterns(&cli.native_labels_match) {
        Ok(patterns) => options.patterns = patterns,
        Err(why) => bail!("--native-labels-match : {why}"),
    }
    if let Some(max) = cli.native_labels_max {
        options.max = max;
    }
    if let Some(max) = cli.native_labels_strings_max {
        options.strings_max = max;
    }
    if let Some(fanout) = cli.native_labels_fragment_fanout {
        options.fragment_fanout = fanout;
    }
    Ok(Some(options))
}

fn find_options(cli: &Cli) -> Result<Option<parser::native_static::FindOptions>> {
    use parser::native_static::{
        parse_find_access, parse_find_base, parse_find_offsets, parse_find_sizes,
        parse_vtables_addresses, parse_vtables_elf, FindOptions,
    };
    let Some(spec) = &cli.native_find else {
        return Ok(None);
    };
    let mut options = FindOptions::default();
    match parse_vtables_elf(spec) {
        Ok(elf) => options.elf = elf,
        Err(why) => bail!("--native-find {spec:?} : {why}"),
    }
    match parse_find_offsets(&cli.native_find_off) {
        Ok(offsets) => options.offsets = offsets,
        Err(why) => bail!("--native-find-off (obligatoire) : {why}"),
    }
    if !cli.native_find_access.is_empty() {
        match parse_find_access(&cli.native_find_access) {
            Ok(access) => options.access = access,
            Err(why) => bail!("--native-find-access : {why}"),
        }
    }
    match parse_find_sizes(&cli.native_find_size) {
        Ok(sizes) => options.sizes = sizes,
        Err(why) => bail!("--native-find-size : {why}"),
    }
    if let Some(text) = &cli.native_find_base {
        match parse_find_base(text) {
            Ok(base) => options.base = base,
            Err(why) => bail!("--native-find-base : {why}"),
        }
    }
    match parse_vtables_addresses(&cli.native_find_in) {
        Ok(functions) => options.functions = functions,
        Err(why) => bail!("--native-find-in : {why}"),
    }
    if let Some(max) = cli.native_find_max {
        options.max = max;
    }
    Ok(Some(options))
}

fn vcalls_options(cli: &Cli) -> Result<Option<parser::native_static::VcallsOptions>> {
    use parser::native_static::{
        parse_find_offsets, parse_vtables_addresses, parse_vtables_elf, VcallsOptions,
    };
    let Some(spec) = &cli.native_vcalls else {
        return Ok(None);
    };
    let mut options = VcallsOptions::default();
    match parse_vtables_elf(spec) {
        Ok(elf) => options.elf = elf,
        Err(why) => bail!("--native-vcalls {spec:?}: {why}"),
    }
    match parse_find_offsets(&cli.native_vcalls_slot) {
        Ok(slots) => options.slots = slots,
        Err(why) => bail!("--native-vcalls-slot (mandatory): {why}"),
    }
    match parse_vtables_addresses(&cli.native_vcalls_in) {
        Ok(functions) => options.functions = functions,
        Err(why) => bail!("--native-vcalls-in: {why}"),
    }
    if let Some(max) = cli.native_vcalls_max {
        options.max = max;
    }
    if let Some(fanout) = cli.native_vcalls_fragment_fanout {
        options.fragment_fanout = fanout;
    }
    Ok(Some(options))
}

/// `--native-slice` : la fonction et ses réglages, `None` sans --native-slice.
fn slice_options(
    cli: &Cli,
) -> Result<(
    Option<parser::native_static::ListingSpec>,
    parser::native_static::SliceOptions,
)> {
    use parser::native_static::{
        parse_slice_at, parse_slice_state, parse_symex_address, parse_symex_spec, SliceOptions,
        MAX_SLICE_DEPTH,
    };
    let mut options = SliceOptions::default();
    let Some(spec) = &cli.native_slice else {
        return Ok((None, options));
    };
    let parsed = match parse_symex_spec(spec) {
        Ok(parsed) => parsed,
        Err(why) => bail!("--native-slice {spec:?} : {why}"),
    };
    match parse_slice_at(&cli.native_slice_at) {
        Ok(queries) => options.queries = queries,
        Err(why) => bail!("--native-slice-at (obligatoire) : {why}"),
    }
    if let Some(depth) = cli.native_slice_depth {
        if depth > MAX_SLICE_DEPTH {
            bail!("--native-slice-depth vaut au plus {MAX_SLICE_DEPTH}");
        }
        options.depth = depth;
    }
    for text in &cli.native_slice_follow {
        match parse_symex_address(text) {
            Ok(at) if options.follow.contains(&at) => {}
            Ok(at) => options.follow.push(at),
            Err(why) => bail!("--native-slice-follow : {why}"),
        }
    }
    if let Some(max_steps) = cli.native_slice_max_steps {
        if max_steps == 0 {
            bail!("--native-slice-max-steps doit valoir au moins 1");
        }
        options.max_steps = max_steps;
    }
    if let Some(max_sources) = cli.native_slice_max_sources {
        options.max_sources = max_sources;
    }
    if !cli.native_slice_state.is_empty() {
        match parse_slice_state(&cli.native_slice_state) {
            Ok(state) => options.state = state,
            Err(why) => bail!("--native-slice-state : {why}"),
        }
    }
    Ok((Some(parsed), options))
}

fn async_graph_options(cli: &Cli) -> Result<Option<parser::native_static::AsyncGraphOptions>> {
    use parser::native_static::{
        check_async_queries, parse_async_kinds, parse_async_paths, parse_vtables_addresses,
        parse_vtables_elf, AsyncGraphOptions, MAX_ASYNC_DEPTH,
    };
    let Some(spec) = &cli.native_async_graph else {
        return Ok(None);
    };
    let mut options = AsyncGraphOptions::default();
    match parse_vtables_elf(spec) {
        Ok(elf) => options.elf = elf,
        Err(why) => bail!("--native-async-graph {spec:?} : {why}"),
    }
    match parse_vtables_addresses(&cli.native_async_from) {
        Ok(from) => options.from = from,
        Err(why) => bail!("--native-async-from : {why}"),
    }
    match parse_vtables_addresses(&cli.native_async_to) {
        Ok(to) => options.to = to,
        Err(why) => bail!("--native-async-to : {why}"),
    }
    if !cli.native_async_path.is_empty() {
        match parse_async_paths(&cli.native_async_path) {
            Ok(paths) => options.paths = paths,
            Err(why) => bail!("--native-async-path : {why}"),
        }
    }
    if let Err(why) = check_async_queries(&options) {
        bail!("--native-async-graph {spec:?} : {why}");
    }
    if let Some(depth) = cli.native_async_depth {
        if depth > MAX_ASYNC_DEPTH {
            bail!("--native-async-depth vaut au plus {MAX_ASYNC_DEPTH}");
        }
        options.depth = Some(depth);
    }
    if let Some(max) = cli.native_async_max {
        options.max = max;
    }
    if !cli.native_async_kinds.is_empty() {
        match parse_async_kinds(&cli.native_async_kinds) {
            Ok(kinds) => options.kinds = kinds,
            Err(why) => bail!("--native-async-kinds : {why}"),
        }
    }
    Ok(Some(options))
}

fn fields_options(cli: &Cli) -> Result<Option<parser::native_static::FieldsOptions>> {
    use parser::native_static::{
        parse_fields_names, parse_vtables_addresses, parse_vtables_elf, FieldsOptions,
    };
    let Some(spec) = &cli.native_fields else {
        return Ok(None);
    };
    let mut options = FieldsOptions::default();
    match parse_vtables_elf(spec) {
        Ok(elf) => options.elf = elf,
        Err(why) => bail!("--native-fields {spec:?} : {why}"),
    }
    match parse_vtables_addresses(&cli.native_fields_fn) {
        Ok(functions) => options.functions = functions,
        Err(why) => bail!("--native-fields-fn : {why}"),
    }
    match parse_fields_names(&cli.native_fields_name) {
        Ok(names) => options.names = names,
        Err(why) => bail!("--native-fields-name : {why}"),
    }
    if let Some(min) = cli.native_fields_min {
        options.min = min;
    }
    if let Some(fanout) = cli.native_fields_fragment_fanout {
        options.fragment_fanout = fanout;
    }
    if let Some(max) = cli.native_fields_max {
        options.max = max;
    }
    Ok(Some(options))
}

/// Une ligne par ELF de `--native-fields`, une par fonction, une par champ.
fn print_fields(f: &drakkar::parser::native_static::FieldsReport) {
    let suffix = if f.truncated { " (tronqué)" } else { "" };
    println!(
        "\nFields {}  candidates {}  retenues {}{suffix} :",
        f.elf, f.functions_total, f.functions_matched
    );
    for function in &f.functions {
        let end = function.fn_end.as_deref().unwrap_or("?");
        let callers: Vec<&str> = function
            .callers
            .iter()
            .map(|c| c.insn_addr.as_str())
            .collect();
        println!(
            "  {}-{end} ({})  champs {}  types [{}]  appelants [{}]",
            function.fn_start,
            function.bound,
            function.fields_count,
            function.struct_names.join(", "),
            callers.join(" ")
        );
        for field in &function.fields {
            let via = field
                .via_fragment
                .as_deref()
                .map_or_else(String::new, |v| format!("  via {v}"));
            println!(
                "    {:<24} {}  {}  {}{via}",
                field.name,
                field.vaddr,
                field.boundary,
                field.sites.join(" ")
            );
        }
    }
}

/// Une ligne par ELF de `--native-async-graph`, une par requête, puis ses
/// nœuds, arêtes, chemins et mots de données.
fn print_async_graph(g: &drakkar::parser::native_static::AsyncGraphReport) {
    use drakkar::parser::native_static::AsyncEdge;
    let edge = |e: &AsyncEdge| {
        let mut line = format!("{} -> {}  {} @{}", e.from, e.to, e.kind, e.insn_addr);
        if let (Some(table), Some(offset)) = (&e.table, &e.offset) {
            line.push_str(&format!("  table {table}+{offset}"));
        }
        if let Some(adrp) = &e.adrp_addr {
            line.push_str(&format!("  adrp {adrp}"));
        }
        if let Some(via) = &e.via_fragment {
            line.push_str(&format!("  via {via}"));
        }
        line
    };
    println!("\nAsync graph {}  tables {} :", g.elf, g.tables_total);
    for q in &g.queries {
        let truncated = if q.truncated { " (tronqué)" } else { "" };
        let paths = q
            .paths_total
            .map_or_else(String::new, |n| format!("  chemins {n}"));
        println!(
            "  {} {} -> {}  nœuds {}  arêtes {}{paths}{truncated}",
            q.kind,
            q.requested.join(","),
            q.resolved.join(","),
            q.nodes_total,
            q.edges_total
        );
        for n in &q.nodes {
            let end = n.fn_end.as_deref().unwrap_or("?");
            println!("    {:>2}  {}-{end} ({})", n.depth, n.fn_start, n.bound);
        }
        for e in &q.edges {
            println!("    {}", edge(e));
        }
        for path in q.paths.iter().flatten() {
            let mut steps: Vec<&str> = path.iter().map(|e| e.from.as_str()).collect();
            steps.extend(path.last().map(|e| e.to.as_str()));
            println!("    chemin {}", steps.join(" -> "));
        }
        for s in &q.stores {
            println!("    stockée {} @{}", s.table, s.vaddr);
        }
    }
}

/// Une ligne par fonction de `--native-slice`, une par requête, une par
/// source avec sa chaîne.
fn print_slice(s: &drakkar::parser::native_static::SliceReport) {
    let end = s.fn_end.as_deref().unwrap_or("?");
    println!("\nSlice {}  {}-{end} ({}) :", s.elf, s.fn_start, s.bound);
    for q in &s.queries {
        let truncated = if q.sources_truncated {
            " (tronqué)"
        } else {
            ""
        };
        let partial = if q.complete { "" } else { "  incomplet" };
        let state = match q.sources_state {
            Some(count) => format!("  state {}: {count} sources", q.state.join(",")),
            None => String::new(),
        };
        println!(
            "  {} {}  sources {}{truncated}  pas {}{partial}{state}",
            q.at, q.location, q.sources_total, q.steps
        );
        for source in &q.sources {
            let what = source.location.as_deref().or(source.value.as_deref());
            let mut line = format!(
                "    {:<13} {}  @{}",
                source.kind,
                what.unwrap_or("-"),
                source.insn_addr
            );
            if let Some(target) = &source.call_target {
                line.push_str(&format!("  -> {target}"));
            }
            if let Some(reason) = source.reason {
                line.push_str(&format!("  {reason}"));
            }
            let [from, to] = source.bytes;
            line.push_str(&format!("  octets {from}..{to}"));
            if !source.aliases.is_empty() {
                line.push_str(&format!("  alias {}", source.aliases.join(" ")));
            }
            if !source.state_stores.is_empty() {
                line.push_str(&format!("  state {}", source.state_stores.join(" ")));
            }
            if !source.chain.is_empty() {
                let steps: Vec<&str> = source.chain.iter().map(|c| c.insn_addr.as_str()).collect();
                let more = if source.chain_truncated { " …" } else { "" };
                line.push_str(&format!("  chaîne {}{more}", steps.join(" ")));
            }
            println!("{line}");
        }
    }
}

/// Une ligne par ELF de `--native-find`, puis une par fonction avec ses
/// comptes, puis une par instruction.
fn print_find(f: &drakkar::parser::native_static::FindReport) {
    let (total, functions) = (f.matches_total, f.functions_total);
    let suffix = if f.truncated { " (tronqué)" } else { "" };
    println!(
        "\nFind {}  accès {total}  fonctions {functions}{suffix} :",
        f.elf
    );
    for function in &f.functions {
        let end = function.fn_end.as_deref().unwrap_or("?");
        let (start, bound) = (&function.fn_start, function.bound);
        let mut line = format!("  {start}-{end} ({bound})");
        for c in &function.counts {
            let (offset, loads, stores, addrs) = (&c.offset, c.loads, c.stores, c.addrs);
            line.push_str(&format!("  {offset}:{loads}/{stores}/{addrs}"));
        }
        println!("{line}");
    }
    for m in &f.matches {
        let size = m.size.map_or_else(|| "-".to_string(), |s| s.to_string());
        let (insn, access, base, offset) = (&m.insn_addr, m.access, &m.base, &m.offset);
        let text = format!("{} {}", m.mnemonic, m.operands);
        let place = match &m.function {
            Some(p) => {
                let end = p.fn_end.as_deref().unwrap_or("?");
                format!("{}-{end} ({})", p.fn_start, p.bound)
            }
            None => "hors fonction".to_string(),
        };
        println!(
            "    {insn}  {access:<5} {size:>2}  {base} {offset}  {}  {place}",
            text.trim_end()
        );
    }
}

/// One line per ELF of `--native-vcalls`, one per function with its counts,
/// then one per match.
fn print_vcalls(v: &drakkar::parser::native_static::VcallsReport) {
    let (total, functions) = (v.matches_total, v.functions_total);
    let suffix = if v.truncated { " (truncated)" } else { "" };
    println!(
        "\nVcalls {}  matches {total}  functions {functions}{suffix}:",
        v.elf
    );
    for function in &v.functions {
        let end = function.fn_end.as_deref().unwrap_or("?");
        let (start, bound) = (&function.fn_start, function.bound);
        let mut line = format!("  {start}-{end} ({bound})");
        for c in &function.counts {
            line.push_str(&format!("  {}:{}", c.slot, c.calls));
        }
        println!("{line}");
    }
    for m in &v.matches {
        let (call, mnemonic, reg) = (&m.call_addr, &m.mnemonic, &m.target_reg);
        let (slot, load) = (&m.slot, &m.load_addr);
        let mut line = format!("    {call}  {mnemonic} {reg}  slot {slot}  load {load}");
        if let Some(via) = &m.via_fragment {
            line.push_str(&format!("  via {via}"));
        }
        if let Some(jump) = &m.jump_addr {
            line.push_str(&format!("  jump {jump}"));
        }
        if let Some(callers) = m.fragment_callers {
            line.push_str(&format!("  shared ({callers} callers)"));
        }
        if let Some(t) = &m.table_src {
            line.push_str(&format!("  table {} {}+{}", t.insn_addr, t.base, t.off));
        }
        if let Some(s) = &m.self_src {
            line.push_str(&format!("  self {} {}+{}", s.insn_addr, s.base, s.off));
        }
        let place = match (&m.fn_start, &m.fn_end) {
            (Some(start), end) => format!("{start}-{}", end.as_deref().unwrap_or("?")),
            (None, _) => "no function".to_string(),
        };
        println!("{line}  {place}");
    }
}

/// Une ligne par ELF de `--native-labels`, puis une par fonction, ses chaînes
/// indentées.
fn print_labels(l: &drakkar::parser::native_static::LabelsReport) {
    let (total, matched) = (l.functions_total, l.functions_matched);
    let shared_only = l.functions_shared_only;
    let suffix = if l.truncated { " (tronqué)" } else { "" };
    println!(
        "\nLabels {}  fonctions {total}  seulement partagées {shared_only}  \
         retenues {matched}{suffix} :",
        l.elf
    );
    for f in &l.functions {
        let end = f.fn_end.as_deref().unwrap_or("?");
        let (start, bound, kind) = (&f.fn_start, f.bound, f.label_kind);
        let mut line = format!("  {start}-{end} ({bound})  {kind}");
        if let Some(label) = &f.label {
            line.push_str(&format!(" {label:?}"));
        }
        if let Some(module) = &f.module {
            line.push_str(&format!("  module {module:?}"));
        }
        if !f.names.is_empty() {
            line.push_str(&format!("  noms {}", f.names.join(",")));
        }
        if !f.all_tags.is_empty() {
            line.push_str(&format!("  tags {}", f.all_tags.join(",")));
        }
        let more = if f.strings_truncated {
            " (tronqué)"
        } else {
            ""
        };
        let (count, shared) = (f.strings_total, f.strings_shared);
        line.push_str(&format!("  chaînes {count} dont partagées {shared}{more}"));
        println!("{line}");
        for s in &f.strings {
            let more = if s.value_truncated { "…" } else { "" };
            let (insn, vaddr, boundary) = (&s.insn_addr, &s.vaddr, s.boundary);
            let mut line = format!("    {insn}  {vaddr}  {boundary}  {:?}{more}", s.value);
            if let Some(via) = &s.via_fragment {
                line.push_str(&format!("  via {via}"));
            }
            if let Some(callers) = s.fragment_callers {
                line.push_str(&format!("  partagée ({callers} appelants)"));
            }
            println!("{line}");
        }
    }
}

/// Une ligne par ELF de `--native-vtables`, puis une par table, ses méthodes
/// et ses références.
fn print_vtables(v: &drakkar::parser::native_static::VtablesReport) {
    let (total, matched) = (v.tables_total, v.tables_matched);
    let suffix = if v.truncated { " (tronqué)" } else { "" };
    println!(
        "\nVtables {}  détectées {total}  retenues {matched}{suffix} :",
        v.elf
    );
    let function = |f: &drakkar::parser::native_static::XrefFunction| {
        let end = f.fn_end.as_deref().unwrap_or("?");
        format!("{}-{end} ({})", f.fn_start, f.bound)
    };
    for t in &v.tables {
        let section = t.section.as_deref().unwrap_or("-");
        let drop = t.drop.as_deref().unwrap_or("-");
        let (vaddr, size, align, count) = (&t.vaddr, &t.size, &t.align, t.methods_count);
        let mut line = format!("  {vaddr}  {section}  drop {drop}");
        line.push_str(&format!("  size {size}  align {align}  {count} méthodes"));
        if let Some(matched) = &t.matched {
            line.push_str(&format!("  trouvée en {}", matched.join(",")));
        }
        println!("{line}");
        for m in &t.methods {
            let (offset, value, at) = (&m.offset, &m.value, function(&m.function));
            println!("    +{offset}  {value}  fonction {at}");
        }
        if let Some(refs) = &t.addr_refs {
            let suffix = if refs.truncated { " (tronqué)" } else { "" };
            println!("    addr_refs  {}{suffix}", refs.total);
            for r in &refs.items {
                let adrp = r.adrp_addr.as_deref().unwrap_or("-");
                let (insn, kind, at) = (&r.insn_addr, r.kind, function(&r.function));
                println!("      {insn}  {kind}  adrp {adrp}  fonction {at}");
            }
        }
        if let Some(refs) = &t.data_refs {
            let suffix = if refs.truncated { " (tronqué)" } else { "" };
            println!("    data_refs  {}{suffix}", refs.total);
            for r in &refs.items {
                let section = r.section.as_deref().unwrap_or("-");
                let (vaddr, relocated) = (&r.vaddr, r.relocated);
                println!("      {vaddr}  section {section}  relocated {relocated}");
            }
        }
    }
}

/// Un bloc par fonction de `--native-symex` : chemins, puis un résumé par watch.
fn print_symex(s: &drakkar::parser::native_static::SymexReport) {
    let (elf, start, entry, bound) = (&s.elf, &s.fn_start, &s.entry, s.bound);
    let end = s.fn_end.as_deref().unwrap_or("?");
    println!("\nSymex {elf}  fonction {start}-{end}  borne {bound}  entrée {entry} :");
    let mut cut = Vec::new();
    for (status, count) in &s.paths_cut {
        cut.push(format!("{status} {count}"));
    }
    let cut = if cut.is_empty() {
        "-".to_string()
    } else {
        cut.join(", ")
    };
    let (paths, abandoned) = (s.paths_explored, s.callees_abandoned);
    let (incomplete, dropped) = (s.callees_incomplete, s.forks_dropped);
    let mut header = format!("  chemins {paths}  coupés {cut}  appelés abandonnés {abandoned}");
    header.push_str(&format!(
        "  incomplets {incomplete}  branchements non ouverts {dropped}"
    ));
    let reruns = s.rounds.len().saturating_sub(1);
    let followed = s.rounds.last().map_or(0, |round| round.follow.len());
    header.push_str(&format!(
        "  relances {reruns}  suivis à la demande {followed}"
    ));
    if !s.directed {
        header.push_str("  non dirigée");
    }
    if s.budget_hit {
        header.push_str("  budget atteint");
    }
    println!("{header}");
    for w in &s.watches {
        let insn = w.instruction.as_deref().unwrap_or("?");
        if !w.reached {
            println!("  watch {}  {insn}  jamais atteinte", w.insn_addr);
            continue;
        }
        println!("  watch {}  {insn}", w.insn_addr);
        for r in &w.results {
            println!("    {}  ({} chemins)", r.summary(), r.paths);
            for p in &r.peeks {
                let bytes: Vec<&str> = p.bytes.iter().map(|b| b.text.as_str()).collect();
                println!("      peek [{}] = {}", p.address.text, bytes.join(", "));
            }
        }
    }
    let (calls, branches) = (s.calls.len(), s.indirect_branches.len());
    println!("  appels consignés {calls}  br non résolus {branches}  (détail : JSON)");
}

/// Extrait les .so natifs vers `out_dir` et affiche le récap (mode `--extract-libs`).
fn print_and_dump_extract(
    ex: &drakkar::parser::native_extract::NativeExtraction,
    out_dir: &std::path::Path,
) -> Result<()> {
    use drakkar::parser::native_arch::Bits;

    println!("== Extraction des bibliothèques natives ==\n");
    println!("{}\n", drakkar::parser::native_extract::legend());

    for name in &ex.unreadable {
        println!("[FAIL]  {name}  — illisible, y compris par le lecteur ZIP tolérant");
    }
    for name in &ex.empty {
        println!("[EMPTY] {name}  — entrée de longueur nulle, ni ELF ni illisible");
    }

    if ex.is_empty() {
        println!("Aucune bibliothèque native (.so ELF) dans l'APK.");
        if !ex.skipped_non_elf.is_empty() {
            println!(
                "Entrées .so non-ELF ignorées : {}",
                ex.skipped_non_elf.join(", ")
            );
        }
        return Ok(());
    }

    std::fs::create_dir_all(out_dir).with_context(|| format!("création {}", out_dir.display()))?;

    println!("Libs extraites ({}) -> {} :", ex.count(), out_dir.display());
    for l in &ex.libs {
        let bits = if l.arch.bits == Bits::B64 {
            "64-bit"
        } else {
            "32-bit"
        };
        let flag = if l.out_of_lib() {
            "  ⚠ HORS lib/ (packer)"
        } else {
            ""
        };
        // nom de sortie aplati : lib/arm64-v8a/foo.so -> lib__arm64-v8a__foo.so
        let flat = l.output_name();
        let dest = out_dir.join(&flat);
        std::fs::write(&dest, &l.bytes).with_context(|| format!("écriture {}", dest.display()))?;
        println!(
            "  {:<38} {:<8} {:<7} {:>9} o  {}  -> {}{}",
            l.location(),
            l.arch.machine.label(),
            bits,
            l.bytes.len(),
            l.sha256,
            flat,
            flag
        );
    }

    if !ex.skipped_non_elf.is_empty() {
        println!("\n.so non-ELF ignorés ({}) :", ex.skipped_non_elf.len());
        for s in &ex.skipped_non_elf {
            println!("  {s}");
        }
    }

    Ok(())
}

/// Analyse une liste de substitutions `DEPUIS=VERS`.
///
/// Découpe sur le PREMIER `=` seulement : un motif peut lui-même en contenir.
fn parse_substitutions(specs: &[String], flag: &str) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for spec in specs {
        match spec.split_once('=') {
            Some((from, to)) if !from.is_empty() => out.push((from.to_string(), to.to_string())),
            _ => bail!("{flag} attend `DEPUIS=VERS`, reçu {spec:?}"),
        }
    }
    Ok(out)
}

/// Dimensionne le pool rayon global (0 = auto, tous les cœurs).
fn setup_jobs(jobs: usize) -> Result<()> {
    if jobs > 0 {
        rayon::ThreadPoolBuilder::new()
            .num_threads(jobs)
            .build_global()?;
    }
    Ok(())
}

/// Options de traitement par lot, communes au pipeline complet et aux inventaires.
fn bulk_options(cli: &Cli) -> bulk::BulkOptions {
    bulk::BulkOptions {
        out_dir: cli.out.clone(),
        recursive: cli.recursive,
        overwrite: cli.overwrite,
        format: cli.format.to_bulk(),
    }
}

/// `--format both` exige une destination fichier : sinon les deux flux se
/// retrouveraient mélangés sur stdout.
fn check_json_dest(format: Format, dest: Option<&std::path::Path>) -> Result<()> {
    if format == Format::Both && dest.is_none() {
        bail!("--format both requiert --json-out <FILE> (le tableau va sur stdout)");
    }
    Ok(())
}

/// Refus explicite de `--format` pour un mode dont la seule sortie est du texte.
/// Un format accepté puis ignoré produit un `.json` qui n'en est pas un, sans
/// que rien ne le signale. Ce qu'il faut faire à la place dépend du mode, d'où
/// `instead` : c'est lui qui porte l'information utile.
fn reject_format(mode: &str, format: Format, instead: &str) -> Result<()> {
    if format != Format::Text {
        bail!(
            "{mode} n'a qu'une sortie texte : --format y est sans effet, donc refusé plutôt \
             qu'ignoré. Retirer --format, ou passer --format text ; {instead}"
        );
    }
    Ok(())
}

/// Le pipeline par défaut ne sait rendre que du JSON. `--format text` n'est pas
/// refusé ici : il est indistinguable du défaut global, que clap applique avant
/// qu'on lise `cli.format`, donc le refuser rejetterait une invocation qui n'a
/// pas passé `--format` du tout. Seules les valeurs qui ne peuvent pas être ce
/// défaut sont refusées.
fn reject_non_json_format(format: Format) -> Result<()> {
    if matches!(format, Format::Both | Format::Csv) {
        bail!(
            "le pipeline par défaut ne rend que du JSON : --format both et \
             --format csv y sont sans effet, donc refusés plutôt qu'ignorés. \
             Passer --format json, ou rien ; pour une synthèse CSV d'un lot, \
             utiliser --bulk <DIR> --format csv"
        );
    }
    Ok(())
}

/// Sérialise un rapport en JSON : vers `dest` si fourni, sinon sur stdout.
fn emit_json<T: serde::Serialize>(report: &T, dest: Option<&std::path::Path>) -> Result<()> {
    let json = serde_json::to_string_pretty(report)?;
    match dest {
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .with_context(|| format!("création {}", parent.display()))?;
                }
            }
            std::fs::write(path, json).with_context(|| format!("écriture {}", path.display()))?;
            eprintln!("JSON écrit dans {}", path.display());
        }
        None => println!("{json}"),
    }
    Ok(())
}

/// En-tête et lignes de `--dyn-entrypoints`, partagés avec `--bundle`.
const DYN_ENTRYPOINTS_HEADER: &str = "sample\torigine\tclasse\tsink\toffset\tappelant\tdetail";

fn dyn_entrypoints_tsv(
    sample: &str,
    report: &drakkar::parser::dyn_entrypoints::DynEntrypointReport,
) -> String {
    let mut out = String::new();
    for e in &report.entrypoints {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t+{}\t{}\t\n",
            sample,
            e.provenance.as_str(),
            e.class,
            e.via,
            e.site,
            e.caller.api()
        ));
    }
    for u in &report.unresolved {
        out.push_str(&format!(
            "{}\t?\t\t{}\t+{}\t{}\t{} {} {}\n",
            sample,
            u.via,
            u.site,
            u.caller.api(),
            u.reason.as_str(),
            u.target_reg
                .map(|r| format!("v{r}"))
                .unwrap_or_else(|| "-".into()),
            u.blocking_insn.as_deref().unwrap_or("-")
        ));
    }
    out
}

/// Entrée d'un mode qui tourne en single comme en bulk. En single, l'entrée a
/// déjà été résolue en tête de `main` et la résolution est reprise ; en bulk,
/// chaque entrée est résolue ici, une par une.
fn resolve_item(
    path: &std::path::Path,
    single: Option<&parser::xapk::Input>,
) -> Result<parser::xapk::Input> {
    match single {
        Some(input) if input.origin() == path => Ok(input.clone()),
        _ => parser::xapk::resolve(path),
    }
}

/// Mode `--bundle` : `out/<sha256>/`, arborescence définie par
/// `--bundle --legend`.
fn run_bundle(input: &parser::xapk::Input, out: &std::path::Path, cli: &Cli) -> Result<()> {
    use parser::bundle_archive;
    use parser::decompile::{self, BundleError, BundleInfo};
    use parser::dyn_entrypoints::InputKind;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let generated_at = parser::cert::fmt_unix_utc(now);

    let src = decompile::open(input.source())?;
    let root = out.join(&src.sha256);
    let zip = bundle_archive::archive_path(out, &src.sha256);
    refuse_existing(&root, cli.overwrite)?;
    if cli.archive {
        refuse_existing(&zip, cli.overwrite)?;
    }
    clear_previous(&root, &zip, cli.overwrite, cli.archive)?;
    let classes_dir = root.join("classes");
    std::fs::create_dir_all(&classes_dir)
        .with_context(|| format!("création {}", classes_dir.display()))?;

    let decompiled = decompile::decompile_all(&src, &classes_dir);
    let mut errors = Vec::new();
    let apk = src.kind == InputKind::Apk;

    let manifest = if apk {
        bundle_part("manifest", &mut errors, || input.manifest_report())
    } else {
        None
    };
    write_bundle_json(&root, "manifest.json", &manifest)?;
    let signing = if apk {
        bundle_part("cert", &mut errors, || input.cert_report())
    } else {
        None
    };
    write_bundle_json(&root, "cert.json", &signing)?;
    let datation = if apk {
        bundle_part("dating", &mut errors, || input.dating_report())
    } else {
        None
    };
    write_bundle_json(&root, "dating.json", &datation)?;

    let engine = match &cli.rules {
        Some(dir) => Engine::load(dir),
        None => Engine::load_cached(cli.refresh),
    };
    let (matches, rules_hash) = match engine {
        Ok(engine) => {
            let matches = bundle_part("rules", &mut errors, || {
                let parsed = parser::parse_any(input.source(), input.splits())?;
                Ok(engine.run(&parsed.features, &parsed.call_graph))
            });
            let hash = if matches.is_some() {
                bundle_part("rules", &mut errors, || engine.rules_hash())
            } else {
                None
            };
            (matches, hash)
        }
        Err(e) => {
            errors.push(BundleError::new("rules", format!("{e:#}")));
            (None, None)
        }
    };
    write_bundle_json(&root, "rules.json", &matches)?;

    let mut tsv = format!("{DYN_ENTRYPOINTS_HEADER}\n");
    let dyn_report = bundle_part("dyn_entrypoints", &mut errors, || {
        parser::dyn_entrypoints::extract_any(input.source())
    });
    if let Some(report) = &dyn_report {
        tsv.push_str(&dyn_entrypoints_tsv(&src.sha256, report));
    }
    write_bundle_file(&root.join("dyn_entrypoints.tsv"), &tsv)?;

    let (pool, pool_errors) = decompile::string_pools(&src);
    errors.extend(pool_errors);
    let strings = serde_json::json!({
        "pool": pool,
        "static_values": decompiled.static_values,
    });
    write_bundle_json(&root, "strings.json", &strings)?;

    let citations = rule_citations(matches.as_deref().unwrap_or(&[]));
    let mut index = decompiled.classes;
    for class in &mut index {
        if let Some(c) = class.descriptor.as_deref().and_then(|d| citations.get(d)) {
            class.rules_direct = c.direct.clone();
            class.rules_path = c.path.clone();
        }
    }
    write_bundle_json(&root, "index.json", &index)?;

    let fidelity = parser::fidelity::Report::new(
        &src.sha256,
        decompile::decompiler_rev(),
        decompiled.fidelity,
    );
    write_bundle_json(&root, "fidelity.json", &fidelity)?;

    let info = BundleInfo::new(&src, &decompiled.stats, generated_at, rules_hash);
    write_bundle_json(&root, "bundle.json", &info)?;

    let mut all_errors = decompiled.errors;
    all_errors.extend(errors);
    write_bundle_json(&root, "errors.json", &all_errors)?;

    let archive = cli
        .archive
        .then(|| bundle_archive::write(&root, &zip, cli.overwrite))
        .transpose()?;

    let s = &decompiled.stats;
    eprintln!(
        "[OK]    {} — {} classes, {} méthodes (ok {}, partial {}, failed {}), {} erreur(s)",
        root.display(),
        s.classes,
        s.methods,
        s.decompile_ok,
        s.decompile_partial,
        s.decompile_failed,
        all_errors.len()
    );
    let report = BundleReport {
        bundle_dir: root.display().to_string(),
        stats: s,
        errors: all_errors.len(),
        archive,
    };
    if cli.format == Format::Json {
        emit_json(&report, cli.json_out.as_deref())?;
    } else {
        print!("{}", bundle_report_text(&report));
    }
    Ok(())
}

/// Rapport de `--bundle` sur stdout (`--bundle --legend`).
#[derive(serde::Serialize)]
struct BundleReport<'a> {
    bundle_dir: String,
    stats: &'a parser::decompile::Stats,
    errors: usize,
    archive: Option<parser::bundle_archive::ArchiveInfo>,
}

fn bundle_report_text(r: &BundleReport) -> String {
    let mut s = format!("bundle_dir\t{}\n", r.bundle_dir);
    if let Some(a) = &r.archive {
        s.push_str(&format!("archive_path\t{}\n", a.path));
        s.push_str(&format!("archive_size\t{}\n", a.size));
        s.push_str(&format!("archive_sha256\t{}\n", a.sha256));
    }
    s
}

/// `--archive` n'a d'effet qu'avec `--bundle` : refusé plutôt qu'ignoré.
fn check_archive(cli: &Cli) -> Result<()> {
    if cli.archive && cli.bundle.is_none() {
        bail!("--archive requiert --bundle : drakkar <APK> --bundle <OUT> --archive");
    }
    Ok(())
}

/// Une sortie de `--bundle` déjà présente n'est remplacée qu'avec --overwrite.
fn refuse_existing(path: &std::path::Path, overwrite: bool) -> Result<()> {
    if path.exists() && !overwrite {
        bail!(
            "{} existe déjà — --overwrite pour le remplacer",
            path.display()
        );
    }
    Ok(())
}

/// Avec --overwrite, efface le bundle précédent : le répertoire, et l'archive
/// quand --archive ne la remplace pas par renommage.
fn clear_previous(
    root: &std::path::Path,
    zip: &std::path::Path,
    overwrite: bool,
    archive: bool,
) -> Result<()> {
    if !overwrite {
        return Ok(());
    }
    if root.exists() {
        std::fs::remove_dir_all(root).with_context(|| format!("suppression {}", root.display()))?;
    }
    if !archive && zip.exists() {
        std::fs::remove_file(zip).with_context(|| format!("suppression {}", zip.display()))?;
    }
    Ok(())
}

/// Une partie du bundle : en cas d'échec, `None` et une entrée d'erreur, pas
/// un abandon.
fn bundle_part<T>(
    stage: &'static str,
    errors: &mut Vec<parser::decompile::BundleError>,
    run: impl FnOnce() -> Result<T>,
) -> Option<T> {
    use parser::decompile::{panic_message, BundleError};
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
        Ok(Ok(v)) => Some(v),
        Ok(Err(e)) => {
            errors.push(BundleError::new(stage, format!("{e:#}")));
            None
        }
        Err(p) => {
            errors.push(BundleError::new(stage, panic_message(&*p)));
            None
        }
    }
}

fn write_bundle_json<T: serde::Serialize>(
    root: &std::path::Path,
    name: &str,
    value: &T,
) -> Result<()> {
    write_bundle_file(&root.join(name), &serde_json::to_string_pretty(value)?)
}

fn write_bundle_file(path: &std::path::Path, body: &str) -> Result<()> {
    std::fs::write(path, body).with_context(|| format!("écriture {}", path.display()))
}

/// Règles qui citent une classe, dans l'ordre de `rules.json`.
#[derive(Debug, Default)]
struct Citations {
    direct: Vec<String>,
    path: Vec<String>,
}

/// Descripteur de classe → règles qui le citent. Directe : descripteur dans
/// `evidence.value`, ou propriétaire de l'avant-dernier nœud d'un chemin (le
/// dernier est l'API, cf. `CallGraph::bfs_path`). Par chemin : propriétaire de
/// tout autre nœud.
fn rule_citations(
    matches: &[drakkar::rules::Match],
) -> std::collections::HashMap<String, Citations> {
    let mut out: std::collections::HashMap<String, Citations> = Default::default();
    for m in matches {
        let mut direct = std::collections::HashSet::new();
        let mut traversed = std::collections::HashSet::new();
        for e in &m.evidence {
            direct.extend(cited_descriptors(&e.value));
            for path in &e.paths {
                if let [.., caller, _api] = path.as_slice() {
                    direct.extend(node_owner(caller));
                }
                traversed.extend(path.iter().filter_map(|n| node_owner(n)));
            }
        }
        for d in &direct {
            let c = out.entry(d.to_string()).or_default();
            c.direct.push(m.id.clone());
        }
        for d in traversed.difference(&direct) {
            let c = out.entry(d.to_string()).or_default();
            c.path.push(m.id.clone());
        }
    }
    out
}

/// `Lowner;` d'un nœud de chemin `Lowner;->nom(desc)ret`.
fn node_owner(node: &str) -> Option<&str> {
    node.split_once("->").map(|(owner, _)| owner)
}

/// Descripteurs de classe complets (`L…;`) qui figurent dans `s`. Un `L`
/// collé à un caractère de nom (`Lx/Lcom/a;`) n'ouvre pas de descripteur.
fn cited_descriptors(s: &str) -> impl Iterator<Item = &str> {
    let bytes = s.as_bytes();
    (0..bytes.len()).filter_map(move |i| {
        if bytes[i] != b'L' || (i > 0 && is_name_byte(bytes[i - 1])) {
            return None;
        }
        let end = i + s[i..].find(';')?;
        Some(&s[i..=end])
    })
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'/') || b >= 0x80
}

/// Rendu console de l'inventaire du manifest (mode `--manifest`).
fn print_manifest(r: &drakkar::parser::manifest_info::ManifestReport) {
    println!("== Manifest ==\n");

    println!("Identité :");
    println!("  package        {}", r.package);
    println!(
        "  version        {} (code {})",
        r.version_name.as_deref().unwrap_or("?"),
        r.version_code.as_deref().unwrap_or("?")
    );
    println!(
        "  sdk            min={} target={} compile={}",
        opt_num(r.sdk.min_sdk),
        opt_num(r.sdk.target_sdk),
        opt_num(r.sdk.compile_sdk)
    );
    if let Some(uid) = &r.shared_user_id {
        println!("  sharedUserId   {uid}");
    }

    println!("\nApplication :");
    println!(
        "  name                   {}",
        r.application.name.as_deref().unwrap_or("(par défaut)")
    );
    if let Some(f) = &r.application.app_component_factory {
        println!("  appComponentFactory    {f}");
    }
    println!(
        "  allowBackup={}  debuggable={}  cleartext={}  hasCode={}  extractNativeLibs={}",
        opt_bool(r.application.allow_backup),
        opt_bool(r.application.debuggable),
        opt_bool(r.application.uses_cleartext_traffic),
        opt_bool(r.application.has_code),
        opt_bool(r.application.extract_native_libs)
    );

    println!("\nPermissions requises ({}) :", r.uses_permissions.len());
    for p in &r.uses_permissions {
        let mut notes = Vec::new();
        if p.sdk23_only {
            notes.push("sdk23+".to_string());
        }
        if let Some(m) = p.max_sdk_version {
            notes.push(format!("maxSdk={m}"));
        }
        let suffix = if notes.is_empty() {
            String::new()
        } else {
            format!("  [{}]", notes.join(", "))
        };
        println!("  {}{}", p.name, suffix);
    }

    if !r.declared_permissions.is_empty() {
        println!(
            "\nPermissions définies par l'app ({}) :",
            r.declared_permissions.len()
        );
        for p in &r.declared_permissions {
            println!(
                "  {:<60} {}",
                p.name,
                p.protection_level.as_deref().unwrap_or("normal")
            );
        }
    }

    println!("\nComposants ({}) :", r.components.total());
    println!(
        "  activities={}  aliases={}  services={}  receivers={}  providers={}",
        r.components.activities.len(),
        r.components.activity_aliases.len(),
        r.components.services.len(),
        r.components.receivers.len(),
        r.components.providers.len()
    );
    println!(
        "\n  {:<16} {:<58} {:<9} PERMISSION",
        "TYPE", "CLASSE", "EXPORTED"
    );
    for c in r.components.iter_all() {
        let exported = match (c.exported_declared, c.exported_effective) {
            (Some(true), _) => "oui",
            (Some(false), _) => "non",
            (None, true) => "oui*",
            (None, false) => "non*",
        };
        println!(
            "  {:<16} {:<58} {:<9} {}",
            c.kind.label(),
            truncate(&c.name, 58),
            exported,
            c.permission.as_deref().unwrap_or("-")
        );
    }
    println!("  (* valeur déduite : android:exported absent du manifest)");

    println!("\nPoints d'entrée ({}) :", r.entrypoints.len());
    if r.entrypoints.is_empty() {
        println!("  aucun");
    }
    for e in &r.entrypoints {
        println!(
            "  {:<24} {:<52} {}",
            e.trigger.label(),
            truncate(&e.component, 52),
            e.detail
        );
    }

    if !r.anomalies.is_empty() {
        println!("\nObservations ({}) :", r.anomalies.len());
        for a in &r.anomalies {
            println!("  - {a}");
        }
    }

    if let Some(c) = &r.container {
        print_container(c);
    }
    println!("\n(légende des étiquettes : --manifest --legend)");
}

/// Rendu console de l'inventaire de signature (mode `--cert`).
fn print_cert(r: &drakkar::parser::cert::SigningReport) {
    use drakkar::parser::cert::hex_colons;

    println!("== Signature ==\n");

    let schemes = r.schemes.labels();
    println!(
        "Schémas détectés : {}",
        if schemes.is_empty() {
            "aucun".to_string()
        } else {
            schemes.join(", ")
        }
    );
    if !r.v1_signature_files.is_empty() {
        println!("Fichiers v1      : {}", r.v1_signature_files.join(", "));
    }
    if !r.signing_block_ids.is_empty() {
        println!("Blocs de signature : {}", r.signing_block_ids.join(", "));
    }

    println!("\nCertificats ({}) :", r.certificates.len());
    for (i, c) in r.certificates.iter().enumerate() {
        let sources: Vec<String> = c.sources.iter().map(|s| s.label()).collect();
        println!("\n  [{}] sources : {}", i + 1, sources.join(", "));
        println!("      subject      {}", c.subject);
        println!(
            "      issuer       {}{}",
            c.issuer,
            if c.self_signed { "  (auto-signé)" } else { "" }
        );
        println!("      serial       {}", c.serial);
        println!(
            "      validité     {} -> {}  ({:.1} ans)",
            c.not_before, c.not_after, c.validity_years
        );
        println!("      signature    {}", c.signature_algorithm);
        println!(
            "      clé publique {}{}{}",
            c.public_key.algorithm,
            c.public_key
                .size_bits
                .map(|b| format!(" {b} bits"))
                .unwrap_or_default(),
            c.public_key
                .curve
                .as_deref()
                .map(|k| format!(" ({k})"))
                .unwrap_or_default()
        );
        println!("      SHA-256      {}", hex_colons(&c.fingerprints.sha256));
        println!("      SHA-1        {}", hex_colons(&c.fingerprints.sha1));
        println!("      MD5          {}", hex_colons(&c.fingerprints.md5));
        println!("      clé SHA-256  {}", c.public_key_sha256);
    }

    if !r.anomalies.is_empty() {
        println!("\nObservations ({}) :", r.anomalies.len());
        for a in &r.anomalies {
            println!("  - {a}");
        }
    }

    if let Some(same) = r.splits_same_signer {
        println!(
            "\nSplits ({}) — même signataire que le base : {same}",
            r.split_signers.len()
        );
        for sp in &r.split_signers {
            let certs = if sp.cert_sha256.is_empty() {
                "(signature illisible)".to_string()
            } else {
                sp.cert_sha256.join(", ")
            };
            println!("  {:<32} {certs}", sp.entry);
        }
    }

    if let Some(c) = &r.container {
        print_container(c);
    }
    println!("\n(légende des champs : --cert --legend)");
}

/// Bloc `container` d'un rapport d'inventaire.
fn print_container(c: &drakkar::parser::xapk::ContainerInfo) {
    println!("\nConteneur {} : {}", c.kind.as_str(), c.path);
    println!("  sha256         {}", c.sha256);
    println!("  base           {}  {}", c.base_entry, c.base_sha256);
    for sp in &c.splits {
        let native = if sp.native { "  natif" } else { "" };
        println!(
            "  split          {}  {}  (id {}){native}",
            sp.entry, sp.sha256, sp.id
        );
    }
    for a in &c.anomalies {
        println!("  écarté         {a}");
    }
}

/// Rendu console des indicateurs de datation (mode `--dating`).
fn print_dating(r: &drakkar::parser::dating::DatingReport) {
    println!("== Indicateurs de datation ==\n");
    println!("{} {}", r.package, r.version_name.as_deref().unwrap_or(""));

    println!("\nCibles d'API (déclarées, pas des dates) :");
    println!(
        "  min={}  target={}  compile={}{}",
        opt_num(r.sdk.min_sdk),
        opt_num(r.sdk.target_sdk),
        opt_num(r.sdk.compile_sdk),
        r.sdk
            .compile_sdk_codename
            .as_deref()
            .map(|c| format!(" ({c})"))
            .unwrap_or_default()
    );
    match r.sdk.compile_minus_target {
        Some(d) => println!("  compile - target = {d}"),
        None => println!("  compile - target = indisponible (compileSdk absent)"),
    }
    if let Some(p) = &r.sdk.platform_build_version_code {
        println!("  platformBuildVersion   {p}");
    }

    println!("\nBornes basses (le build est postérieur) :");
    for s in &r.signatures {
        println!(
            "  clé {}  {}  ({})",
            s.not_before,
            s.subject_cn.as_deref().unwrap_or("?"),
            s.source
        );
    }
    if !r.signing_schemes.is_empty() {
        println!("  schémas de signature   {}", r.signing_schemes.join("+"));
    }
    for d in &r.dex_files {
        println!(
            "  {:<14} format {}  -> API {}  ({} chaînes)",
            d.entry,
            d.format_version,
            d.api_floor
                .map(|a| a.to_string())
                .unwrap_or_else(|| "?".into()),
            d.string_count
        );
    }
    println!(
        "  plancher retenu        {}",
        r.toolchain_floor_api
            .map(|a| format!("API {a}"))
            .unwrap_or_else(|| "indisponible".into())
    );

    println!(
        "\nHorodatages de l'archive ({} entrées) :",
        r.archive.entry_count
    );
    println!(
        "  {} -> {}  ({} valeurs distinctes)",
        r.archive.earliest.as_deref().unwrap_or("?"),
        r.archive.latest.as_deref().unwrap_or("?"),
        r.archive.distinct_count
    );
    if r.archive.normalized {
        println!("  NORMALISÉS — build reproductible, ces dates ne datent rien");
    }
    if let Some(s) = &r.archive.sentinel {
        println!("  sentinelle reconnue    {s}");
    }

    if !r.library_versions.is_empty() {
        println!(
            "\nVersions de bibliothèques ({}) :",
            r.library_versions.len()
        );
        for l in &r.library_versions {
            println!("  {:<48} {}", l.module, l.version);
        }
    }

    if !r.build_metadata.is_empty() {
        println!("\nMétadonnées de build :");
        for m in &r.build_metadata {
            println!("  {}  ({} o conservés)", m.entry, m.content.len());
        }
    }

    if r.code_dates.is_empty() {
        println!("\nLittéraux de date dans le code : aucun");
    } else {
        println!(
            "\nLittéraux de date dans le code ({}) :",
            r.code_dates.len()
        );
        for d in &r.code_dates {
            println!("  {}  ({} occurrence(s))", d.value, d.occurrences);
        }
    }

    if let Some(c) = &r.container {
        print_container(c);
    }
    println!("\n(nature exacte de chaque indicateur : --dating --legend)");
}

fn opt_num(v: Option<u32>) -> String {
    v.map(|n| n.to_string()).unwrap_or_else(|| "?".into())
}

/// Rendu console du diff DEX (mode `--diff-dex`).
fn print_diff_dex(r: &drakkar::parser::diff_dex::DiffReport) {
    println!("== Diff DEX ==\n");
    println!("A  {}", r.input_a);
    println!("B  {}", r.input_b);
    println!(
        "\nClasses applicatives : A={}  B={}   Méthodes : A={}  B={}",
        r.classes_a, r.classes_b, r.methods_a, r.methods_b
    );

    println!("\nSimilarité globale :");
    println!(
        "  méthodes identiques (Jaccard, ordre-insensible)   {:.4}",
        r.jaccard_methods
    );
    println!(
        "  {}-gramme de méthodes (Jaccard, ordre-sensible)    {:.4}",
        r.ngram, r.jaccard_ngram
    );

    println!(
        "\nAppariement par classe (seuil proche = {:.2}) :",
        r.threshold
    );
    println!(
        "  identiques   {}   (par nom {}, par empreinte seule {})",
        r.identical_classes, r.identical_by_name, r.identical_by_hash
    );
    if r.identical_by_hash > 0 {
        println!(
            "               /!\\ {} paire(s) appariée(s) sur la seule empreinte : soit un renommage",
            r.identical_by_hash
        );
        println!("                   réel de classe, soit un appariement douteux entre classes de");
        println!("                   même forme (POJO). À vérifier dans le JSON.");
    }
    println!("  proches      {}", r.near_classes);
    println!("  only in A    {}", r.only_in_a.len());
    println!("  only in B    {}", r.only_in_b.len());

    println!("\nValeurs de champs statiques (encoded_static_values, hors instructions) :");
    println!(
        "  comparées    {}   divergentes {}",
        r.static_fields_compared, r.static_fields_diverging
    );
    if r.static_fields_diverging > 0 {
        println!("               /!\\ une valeur statique divergente est INVISIBLE aux empreintes");
        println!("                   d'opcodes : les Jaccard ci-dessus ne la voient pas. Détail :");
        println!(
            "                   --diff-explain (catégorie valeur-statique) sur le même couple,"
        );
        println!("                   contre-épreuve : --diff-strings.");
    }

    if !r.near.is_empty() {
        println!("\nClasses proches (Jaccard décroissant) :");
        for p in &r.near {
            println!(
                "  {:.4}  {:<44} ↔ {:<44} ({}/{} méthodes)",
                p.jaccard, p.class_a, p.class_b, p.methods_a, p.methods_b
            );
        }
    }

    if !r.only_in_a.is_empty() {
        println!("\nClasses propres à A ({}) :", r.only_in_a.len());
        for c in &r.only_in_a {
            println!("  {c}");
        }
    }
    if !r.only_in_b.is_empty() {
        println!("\nClasses propres à B ({}) :", r.only_in_b.len());
        for c in &r.only_in_b {
            println!("  {c}");
        }
    }

    println!(
        "\n(le détail des classes identiques est dans le JSON ; légende : --diff-dex --legend)"
    );
}

/// Ce que la passe assets émet sur stdout. Les deux formes sont disjointes :
/// l'en-tête TSV doit décrire exactement les colonnes produites.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AssetsOutput {
    /// Inventaire par asset (`--list-assets`, `--extract-assets`).
    Inventory,
    /// Empreinte d'ensemble par échantillon (`--assets-fingerprint`).
    Fingerprint,
}

/// Inventaire (`--list-assets`) ou export (`--extract-assets`) des assets.
///
/// stdout ne porte que le TSV, dont l'en-tête décrit exactement les colonnes
/// émises ; tout le reste — résumé, empreinte d'ensemble, entrées écartées,
/// échantillons illisibles — part sur stderr, pour que `| awk` et `> fichier`
/// restent utilisables.
fn run_assets(
    inputs: &[PathBuf],
    rejected: &[(PathBuf, String)],
    single: Option<&drakkar::parser::xapk::Input>,
    opts: &drakkar::parser::assets::AssetsOptions,
    out: Option<&std::path::Path>,
    bulk_mode: bool,
    mode: AssetsOutput,
) -> Result<()> {
    use drakkar::parser::assets;

    let mut index = assets::BulkIndex::default();

    // Sous filtre par hash, la sortie devient le pivot étroit : seule l'identité
    // compte quand on cherche qui porte une charge connue. La colonne `sample`
    // y est toujours présente, c'est l'axe du croisement.
    let narrow = opts.hash_filter.is_some();
    let shape = assets::TsvShape {
        sample: bulk_mode || narrow,
        written: out.is_some(),
        narrow,
    };

    // B4 : une entrée écartée pour la taille n'est jamais hachée, donc jamais
    // testée. Sans cet avertissement et le compteur final, l'absence de
    // correspondance se lirait comme l'absence de l'asset.
    if narrow && opts.max_size.is_some() {
        eprintln!(
            "[AVERT] --assets-max-size est actif avec un filtre par hash : les entrées \
             au-delà du plafond ne sont pas hachées, donc jamais testées. Leur nombre \
             est récapitulé en fin de passe."
        );
    }
    if narrow && !opts.include.is_empty() {
        eprintln!(
            "[AVERT] --assets-include restreint le jeu testé par le filtre par hash : \
             un asset hors motif ne sera pas signalé absent, il n'aura pas été examiné."
        );
    }

    let mut total_not_evaluated = 0usize;

    // Un fichier à signature ZIP dont aucun lecteur n'a tiré de manifest est
    // nommé, pas écarté en silence : sur un corpus nommé par hachage, une
    // disparition muette est indiscernable d'une absence.
    for (path, why) in rejected {
        eprintln!(
            "[FAIL]  {}  — non reconnu comme APK : {why}",
            path.display()
        );
        index.failed.push(assets::FailedSample {
            sample: stem_of(path),
            path: path.display().to_string(),
            reason: format!("non reconnu comme APK : {why}"),
        });
    }

    match mode {
        AssetsOutput::Fingerprint => println!("{}", assets::fingerprint_tsv_header()),
        AssetsOutput::Inventory => println!("{}", assets::tsv_header(shape)),
    }

    for apk in inputs {
        let sample = stem_of(apk);

        // Une archive pourrie peut faire paniquer un décodeur : on isole pour
        // qu'elle ne tue pas le lot.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let input = resolve_item(apk, single)?;
            assets::collect(input.source(), opts)
        }));
        let mut report = match outcome {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                eprintln!("[FAIL]  {sample} — {e:#}");
                index.failed.push(assets::FailedSample {
                    sample,
                    path: apk.display().to_string(),
                    reason: format!("{e:#}"),
                });
                continue;
            }
            Err(_) => {
                eprintln!("[PANIC] {sample} — inventaire abandonné");
                index.failed.push(assets::FailedSample {
                    sample,
                    path: apk.display().to_string(),
                    reason: "panique pendant la lecture de l'archive".into(),
                });
                continue;
            }
        };

        // En bulk, un sous-répertoire par échantillon ; en single, le DIR demandé.
        let dest = out.map(|d| {
            if bulk_mode {
                d.join(&sample)
            } else {
                d.to_path_buf()
            }
        });
        if let Some(dir) = &dest {
            match assets::write_all(&mut report, dir) {
                Ok(json) => eprintln!("[JSON]  {sample} — {}", json.display()),
                Err(e) => {
                    eprintln!("[FAIL]  {sample} — écriture : {e:#}");
                    index.failed.push(assets::FailedSample {
                        sample: sample.clone(),
                        path: apk.display().to_string(),
                        reason: format!("écriture : {e:#}"),
                    });
                    continue;
                }
            }
        }

        total_not_evaluated += report.not_evaluated;

        match mode {
            AssetsOutput::Fingerprint => {
                println!("{}", assets::fingerprint_tsv_row(&sample, &report));
            }
            AssetsOutput::Inventory => {
                for e in &report.entries {
                    println!(
                        "{}",
                        assets::tsv_row(e, shape.sample.then_some(sample.as_str()), shape)
                    );
                }
            }
        }
        for sk in &report.skipped {
            eprintln!("[SKIP]  {sample} — {} : {}", sk.entry, sk.reason);
        }

        // L'empreinte d'ensemble est l'axe de regroupement. L'absence d'assets
        // est dite en toutes lettres : sortir l'empreinte de la chaîne vide
        // ferait un faux cluster de tous les APK sans assets.
        let fp = match &report.fingerprint {
            Some(f) => format!("empreinte {f}"),
            None => format!("PAS D'EMPREINTE ({})", report.fingerprint_status),
        };
        eprintln!(
            "[OK]    {sample} — {} asset(s) retenu(s) sur {} vus ({} entrées, lecteur {}), \
             {} illisible(s), {} non évaluée(s), {fp}",
            report.count(),
            report.assets_seen,
            report.scanned,
            report.reader.as_str(),
            report.skipped.len(),
            report.not_evaluated
        );

        index.samples.push(assets::BulkSample {
            sample,
            path: apk.display().to_string(),
            apk_sha256: report.apk_sha256.clone(),
            reader: report.reader,
            assets: report.count(),
            skipped: report.skipped.len(),
            not_evaluated: report.not_evaluated,
            fingerprint: report.fingerprint.clone(),
            fingerprint_status: report.fingerprint_status.clone(),
            out_dir: dest.map(|d| d.display().to_string()),
        });
    }

    // L'index global n'a de sens que là où quelque chose est écrit : --list-assets
    // n'écrit rien, par construction.
    if bulk_mode {
        if let Some(dir) = out {
            let path = index.write(dir)?;
            eprintln!("[INDEX] {}", path.display());
        }
    }

    if narrow && total_not_evaluated > 0 {
        eprintln!(
            "[AVERT] {total_not_evaluated} entrée(s) non évaluée(s) sur l'ensemble du lot : \
             jamais hachées, donc jamais confrontées au filtre. Une absence de \
             correspondance ne vaut PAS absence de l'asset — relancer sans \
             --assets-max-size pour trancher."
        );
    }

    eprintln!(
        "[FIN]   {} échantillon(s) inventorié(s), {} en échec, {} entrée(s) non évaluée(s)",
        index.samples.len(),
        index.failed.len(),
        total_not_evaluated
    );
    Ok(())
}

/// Ce que la passe ressources émet. Les formes sont disjointes : l'en-tête TSV
/// doit décrire exactement les colonnes produites.
enum ResourceOutput {
    /// `--resource` et/ou `--resource-id` : résolution ciblée.
    Lookup {
        names: Vec<String>,
        ids: Vec<String>,
    },
    /// `--resources [TYPE…]` : dump, filtrable par type.
    Dump(Vec<String>),
    /// `--resource-xref` : une ligne par usage depuis le code.
    Xref,
    /// `--resource-orphans` : entrées qu'aucune constante du DEX ne cite.
    Orphans,
}

/// Lecture de `resources.arsc`, résolutions et jointure vers le DEX.
///
/// stdout ne porte que le TSV (ou le JSON) ; résumés, anomalies de parsing,
/// correspondances manquantes et échantillons illisibles partent sur stderr,
/// pour que `| awk` et `> fichier` restent utilisables.
fn run_resources(
    inputs: &[PathBuf],
    rejected: &[(PathBuf, String)],
    single: Option<&drakkar::parser::xapk::Input>,
    mode: &ResourceOutput,
    bulk_mode: bool,
    format: Format,
    json_out: Option<&std::path::Path>,
) -> Result<()> {
    use drakkar::parser::{arsc, resource_xref};

    let needs_xref = matches!(mode, ResourceOutput::Xref | ResourceOutput::Orphans);
    let mut payloads: Vec<serde_json::Value> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    let mut emitted = 0usize;

    if format.wants_text() {
        match mode {
            ResourceOutput::Xref => println!(
                "sample\tclasse\tmethode\toffset\tid\ttype\tnom\tvaleur\torigine\tconsommateur"
            ),
            _ => println!("sample\ttype\tnom\tid\tvaleur"),
        }
    }

    // Un fichier à signature ZIP dont aucun lecteur n'a tiré de manifest est
    // nommé, pas écarté en silence.
    for (path, why) in rejected {
        eprintln!(
            "[FAIL]  {}  — non reconnu comme APK : {why}",
            path.display()
        );
        failures.push(format!(
            "{} : non reconnu comme APK : {why}",
            path.display()
        ));
    }

    for apk in inputs {
        let sample = stem_of(apk);

        // Une table trafiquée peut faire paniquer un décodeur : on isole pour
        // qu'un échantillon ne tue pas le lot.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let input = resolve_item(apk, single)?;
            let apk = input.source();
            let table = arsc::extract(apk)?;
            let xref = if needs_xref {
                Some(resource_xref::scan(apk, &table)?)
            } else {
                None
            };
            Ok::<_, anyhow::Error>((table, xref))
        }));
        let (table, xref) = match outcome {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                eprintln!("[FAIL]  {sample} — {e:#}");
                failures.push(format!("{sample} : {e:#}"));
                continue;
            }
            Err(_) => {
                eprintln!("[PANIC] {sample} — lecture des ressources abandonnée");
                failures.push(format!(
                    "{sample} : panique pendant la lecture des ressources"
                ));
                continue;
            }
        };

        for a in &table.anomalies {
            eprintln!("[NOTE]  {sample} — {a}");
        }
        let packages: Vec<String> = table
            .packages
            .iter()
            .map(|p| {
                format!(
                    "{:#04x}={}",
                    p.id,
                    if p.name.is_empty() {
                        "?"
                    } else {
                        p.name.as_str()
                    }
                )
            })
            .collect();

        if let Some(xref) = &xref {
            let st = &xref.stats;
            eprintln!(
                "[XREF]  {sample} — entiers {} -> candidats {} -> retenus {} | rejetes {} \
                 ({:.1}% des candidats, {} valeurs distinctes) | sget {} (sur {} champs R \
                 indexes) | defs_R {} | corrobores {} ({:.1}%) -> faux positifs residuels \
                 <= {:.1}%",
                st.integers,
                st.candidates,
                st.matched,
                st.rejected,
                st.rejection_rate(),
                st.distinct_rejected,
                st.via_static_field,
                st.static_fields_indexed,
                st.r_class_defs,
                st.corroborated,
                st.corroboration_rate(),
                st.residual_fp_bound()
            );
        }

        // Sélection des entrées à émettre, selon le mode.
        let mut selected: Vec<&arsc::ResourceEntry> = Vec::new();
        match mode {
            ResourceOutput::Lookup { names, ids } => {
                let mut seen = std::collections::HashSet::new();
                for name in names {
                    let hits = table.by_name(name);
                    if hits.is_empty() {
                        eprintln!("[MISS]  {sample} — nom absent de la table : {name}");
                    }
                    for e in hits {
                        if seen.insert(e.id) {
                            selected.push(e);
                        }
                    }
                }
                for spec in ids {
                    let candidates = arsc::parse_id_candidates(spec);
                    match candidates.iter().find_map(|id| table.by_id(*id)) {
                        Some(e) => {
                            if seen.insert(e.id) {
                                selected.push(e);
                            }
                        }
                        None => eprintln!(
                            "[MISS]  {sample} — identifiant absent de la table : {spec} \
                             (lu comme {})",
                            candidates
                                .iter()
                                .map(|v| format!("{v:#010x}"))
                                .collect::<Vec<_>>()
                                .join(" ou ")
                        ),
                    }
                }
            }
            ResourceOutput::Dump(types) => {
                let wanted: Vec<String> = types.iter().map(|t| t.to_lowercase()).collect();
                selected = table
                    .entries
                    .iter()
                    .filter(|e| wanted.is_empty() || wanted.contains(&e.type_name.to_lowercase()))
                    .collect();
                if !wanted.is_empty() && selected.is_empty() {
                    eprintln!(
                        "[MISS]  {sample} — aucun type parmi {} ; types presents : {}",
                        wanted.join(", "),
                        table.type_names().join(", ")
                    );
                }
            }
            ResourceOutput::Orphans => {
                if let Some(x) = &xref {
                    selected = resource_xref::orphans(&table, x);
                }
            }
            ResourceOutput::Xref => {}
        }

        if format.wants_text() {
            match (mode, &xref) {
                (ResourceOutput::Xref, Some(x)) => {
                    for u in &x.uses {
                        println!(
                            "{}\t{}\t{}\t+{}\t{}\t{}\t{}\t{}\t{}\t{}",
                            sample,
                            u.class,
                            u.method,
                            u.site,
                            u.id_hex(),
                            u.type_name,
                            u.name,
                            u.value_tsv(),
                            u.origin.as_str(),
                            u.consumer.as_deref().unwrap_or("")
                        );
                    }
                }
                _ => {
                    for e in &selected {
                        println!(
                            "{}\t{}\t{}\t{}\t{}",
                            sample,
                            e.type_name,
                            e.name,
                            e.id_hex(),
                            e.value_tsv()
                        );
                    }
                }
            }
        }

        if format.wants_json() {
            let mut payload = serde_json::json!({
                "sample": sample,
                "path": apk.display().to_string(),
                "packages": table.packages,
                "entries_total": table.entries.len(),
                "global_strings": table.global_strings,
                "anomalies": table.anomalies,
            });
            match (mode, &xref) {
                (ResourceOutput::Xref, Some(x)) => {
                    payload["stats"] = serde_json::to_value(&x.stats)?;
                    payload["uses"] = serde_json::to_value(&x.uses)?;
                }
                (ResourceOutput::Orphans, Some(x)) => {
                    payload["stats"] = serde_json::to_value(&x.stats)?;
                    payload["orphans"] = serde_json::to_value(&selected)?;
                }
                _ => payload["entries"] = serde_json::to_value(&selected)?,
            }
            payloads.push(payload);
        }

        let lines = match (mode, &xref) {
            (ResourceOutput::Xref, Some(x)) => x.uses.len(),
            _ => selected.len(),
        };
        emitted += lines;
        eprintln!(
            "[OK]    {sample} — {lines} ligne(s) sur {} entree(s), package(s) {}, \
             {} chaine(s) au pool global{}",
            table.entries.len(),
            packages.join(" "),
            table.global_strings,
            match mode {
                ResourceOutput::Orphans => format!(
                    ", soit {:.1}% de la table non referencee depuis le code",
                    if table.entries.is_empty() {
                        0.0
                    } else {
                        100.0 * lines as f64 / table.entries.len() as f64
                    }
                ),
                _ => String::new(),
            }
        );
    }

    if format.wants_json() {
        // En single, l'objet seul : `| jq .entries` doit marcher sans indexer
        // un tableau d'un élément.
        if bulk_mode {
            emit_json(&payloads, json_out)?;
        } else if let Some(p) = payloads.first() {
            emit_json(p, json_out)?;
        }
    }

    if matches!(mode, ResourceOutput::Orphans) {
        eprintln!(
            "[AVERT] « orpheline » veut dire NON REFERENCEE DEPUIS LE CODE, pas « inutilisee » : \
             une ressource citee par un layout, un style, un theme ou le manifeste sort ici. \
             Voir --resource-orphans --legend pour l'angle mort des APK non minifies."
        );
    }

    eprintln!(
        "[FIN]   {} echantillon(s) candidat(s), {} en echec, {emitted} ligne(s) emise(s)",
        inputs.len() + rejected.len(),
        failures.len()
    );

    // En single, un echec est l'echec de la commande : code de retour non nul.
    if !bulk_mode {
        if let Some(why) = failures.first() {
            bail!("{why}");
        }
    }
    Ok(())
}

/// Nom de base d'un échantillon, sans extension. Les corpus nommés par hachage
/// n'en ont pas, d'où le repli.
fn stem_of(p: &std::path::Path) -> String {
    p.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".into())
}

/// Affiche le résultat d'une extraction ciblée et écrit les entrées dans `dir`.
///
/// Le SHA-256 est celui du contenu **décompressé** : c'est lui qu'on rapproche du
/// corpus. Le type est reniflé sur les octets de tête, jamais déduit de
/// l'extension — un APK embarqué s'appelle souvent `plugin`, sans extension.
fn print_and_dump_entries(
    ex: &drakkar::parser::entry_extract::EntryExtraction,
    dir: &std::path::Path,
) -> Result<()> {
    println!("== Extraction ciblée ==");
    println!("Motifs   : {}", ex.patterns.join(", "));
    println!(
        "Entrées  : {} retenue(s) sur {} dans l'archive",
        ex.count(),
        ex.scanned
    );
    for name in &ex.unreadable {
        println!("[FAIL]   {name}  — illisible, y compris par le lecteur ZIP tolérant");
    }

    if ex.is_empty() {
        println!("\nAucune entrée ne correspond. `--list-entries` donne l'arborescence.");
        return Ok(());
    }

    println!();
    for e in &ex.entries {
        let dest = e.write_to(dir)?;
        println!("  {}", e.entry);
        println!("      type      {}", e.kind);
        println!(
            "      taille    {} o  (compressé {} o)",
            e.size, e.compressed_size
        );
        println!("      entropie  {:.2}", e.entropy);
        println!("      SHA-256   {}", e.sha256);
        println!("      écrit     {}", dest.display());
    }

    println!("\n(nature exacte de chaque champ : --extract-entry --legend)");
    Ok(())
}

fn opt_bool(v: Option<bool>) -> String {
    match v {
        Some(true) => "true".into(),
        Some(false) => "false".into(),
        None => "-".into(),
    }
}

/// Tronque une chaîne à `max` caractères en préservant la fin (le nom de classe
/// discriminant est en suffixe : `com.très.long.package.MaClasse`).
fn truncate(s: &str, max: usize) -> String {
    let n = s.chars().count();
    if n <= max {
        return s.to_string();
    }
    let skip = n - (max - 1);
    format!("…{}", s.chars().skip(skip).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    // --- #9 : `--format both` exige une destination fichier ---

    #[test]
    fn both_without_json_out_is_refused() {
        assert!(check_json_dest(Format::Both, None).is_err());
    }

    #[test]
    fn both_with_json_out_is_accepted() {
        assert!(check_json_dest(Format::Both, Some(Path::new("/tmp/report.json"))).is_ok());
    }

    #[test]
    fn the_other_formats_need_no_destination() {
        for format in [Format::Text, Format::Json, Format::Csv] {
            assert!(check_json_dest(format, None).is_ok(), "{format:?}");
        }
    }

    // --- #10, #12 : un mode sans JSON refuse `--format` au lieu de l'ignorer ---

    #[test]
    fn a_text_only_mode_accepts_only_text() {
        assert!(reject_format("--disasm", Format::Text, "voir --diff-dex").is_ok());
        for format in [Format::Json, Format::Both, Format::Csv] {
            assert!(
                reject_format("--disasm", format, "voir --diff-dex").is_err(),
                "{format:?}"
            );
        }
    }

    #[test]
    fn the_refusal_names_the_mode_and_what_to_use_instead() {
        let message = reject_format("--disasm", Format::Json, "utiliser --diff-explain")
            .unwrap_err()
            .to_string();
        assert!(message.contains("--disasm"), "{message}");
        assert!(message.contains("--format text"), "{message}");
        assert!(message.contains("utiliser --diff-explain"), "{message}");
    }

    // --- #13 : le pipeline par défaut refuse ce qu'il ne sait pas rendre ---

    #[test]
    fn the_default_pipeline_refuses_both_and_csv() {
        assert!(reject_non_json_format(Format::Both).is_err());
        assert!(reject_non_json_format(Format::Csv).is_err());
    }

    /// `text` doit passer : il est indistinguable du défaut global, donc le
    /// refuser rejetterait `drakkar sample.apk`, qui n'a pas passé --format.
    #[test]
    fn the_default_pipeline_still_accepts_the_global_default() {
        assert!(reject_non_json_format(Format::Text).is_ok());
        assert!(reject_non_json_format(Format::Json).is_ok());
    }

    // --- --bundle : une preuve cite une classe par son descripteur entier ---

    #[test]
    fn a_descriptor_is_cited_only_as_a_whole_token() {
        let cited: Vec<&str> = cited_descriptors("Lcom/a/B;->run").collect();
        assert_eq!(cited, ["Lcom/a/B;"]);
        let cited: Vec<&str> = cited_descriptors("(Lcom/a/B;[Lx/Y;)V").collect();
        assert_eq!(cited, ["Lcom/a/B;", "Lx/Y;"]);
        assert_eq!(cited_descriptors("Lx/Lcom/a/B;").count(), 1);
    }

    #[test]
    fn the_immediate_caller_is_direct_and_the_rest_of_the_path_is_not() {
        let m = drakkar::rules::Match {
            id: "R1".into(),
            name: String::new(),
            tactic: String::new(),
            evidence: vec![drakkar::rules::Evidence {
                kind: "api".into(),
                value: "Landroid/telephony/SmsManager;->sendTextMessage".into(),
                reachable: Some(true),
                score: None,
                depth: Some(2),
                fanin: Some(1),
                paths: vec![vec![
                    "Lcom/a/Main;->onCreate(Landroid/os/Bundle;)V".into(),
                    "Lcom/a/Sms;->send(Ljava/lang/String;)V".into(),
                    "Landroid/telephony/SmsManager;->sendTextMessage(LLLLL)V".into(),
                ]],
            }],
        };
        let c = rule_citations(&[m]);
        assert_eq!(c["Lcom/a/Sms;"].direct, ["R1"]);
        assert!(c["Lcom/a/Sms;"].path.is_empty());
        assert_eq!(c["Lcom/a/Main;"].path, ["R1"]);
        assert!(c["Lcom/a/Main;"].direct.is_empty());
        assert_eq!(c["Landroid/telephony/SmsManager;"].direct, ["R1"]);
        assert!(c["Landroid/telephony/SmsManager;"].path.is_empty());
        assert!(!c.contains_key("Landroid/os/Bundle;"));
    }

    // --- --archive : seulement avec --bundle, jamais d'écrasement implicite ---

    #[test]
    fn archive_without_bundle_is_refused() {
        let argv = ["drakkar", "sample.apk", "--archive"];
        let cli = Cli::try_parse_from(argv).unwrap();
        let message = check_archive(&cli).unwrap_err().to_string();
        assert!(message.contains("--bundle"), "{message}");
    }

    #[test]
    fn archive_with_bundle_is_accepted() {
        let argv = ["drakkar", "sample.apk", "--bundle", "/out", "--archive"];
        let cli = Cli::try_parse_from(argv).unwrap();
        assert!(check_archive(&cli).is_ok());
    }

    #[test]
    fn an_existing_output_needs_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let zip = dir.path().join("x.bundle.zip");
        assert!(refuse_existing(&zip, false).is_ok());
        std::fs::write(&zip, "").unwrap();
        assert!(refuse_existing(&zip, false).is_err());
        assert!(refuse_existing(&zip, true).is_ok());
    }

    #[test]
    fn overwrite_without_archive_removes_the_previous_archive() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("b");
        let zip = dir.path().join("b.bundle.zip");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("bundle.json"), "{}").unwrap();
        std::fs::write(&zip, "").unwrap();

        clear_previous(&root, &zip, false, false).unwrap();
        assert!(root.exists() && zip.exists());

        clear_previous(&root, &zip, true, true).unwrap();
        assert!(!root.exists());
        assert!(zip.exists(), "--archive la remplace par renommage");

        std::fs::create_dir_all(&root).unwrap();
        clear_previous(&root, &zip, true, false).unwrap();
        assert!(!root.exists());
        assert!(!zip.exists());
    }

    #[test]
    fn the_text_report_names_the_archive_whole() {
        let sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let stats = parser::decompile::Stats::default();
        let mut report = BundleReport {
            bundle_dir: "/out/b".into(),
            stats: &stats,
            errors: 0,
            archive: None,
        };
        assert_eq!(bundle_report_text(&report), "bundle_dir\t/out/b\n");
        report.archive = Some(parser::bundle_archive::ArchiveInfo {
            path: "/out/b.bundle.zip".into(),
            size: 42,
            sha256: sha256.into(),
        });
        let expected = format!(
            "bundle_dir\t/out/b\narchive_path\t/out/b.bundle.zip\narchive_size\t42\narchive_sha256\t{sha256}\n"
        );
        assert_eq!(bundle_report_text(&report), expected);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["archive"]["sha256"], sha256);
        assert_eq!(json["archive"]["size"], 42);
    }
}
