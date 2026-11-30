//! Tranche du graphe d'appel autour d'une méthode (`--callgraph`).
use crate::bulk::{OrphanRoots, RootsMode};
use crate::cfg::{descriptor_matches, SliceDirection, SliceEdge, SliceSide};
use crate::model::{ApkFeatures, DexOrigin, MethodRef};
use crate::parser::xapk::ContainerInfo;
use crate::parser::ParsedApk;
use anyhow::{bail, Result};
use petgraph::graph::NodeIndex;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

pub const MAX_ROOT_PATHS: usize = 10;

const NO_DEFINITION: &str = "aucune méthode de cette classe et de ce nom n'est définie dans le \
                             DEX lu, et aucune instruction invoke-* ne la référence";

const NO_EDGE_NOTE: &str =
    "\n(« pas d'arête » n'est pas une preuve d'absence d'appel — --callgraph --legend)\n";

/// Méthode demandée : `Lcom/x/Y;->name(desc)ret` ou `Lcom/x/Y;->name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodQuery {
    pub class: String,
    pub name: String,
    pub descriptor: Option<String>,
}

impl MethodQuery {
    pub fn parse(s: &str) -> Result<Self> {
        const FORMS: &str = "attendu `Lcom/x/Y;->nom(desc)ret` ou `Lcom/x/Y;->nom`";
        let Some((class, rest)) = s.split_once("->") else {
            bail!("--callgraph : `{s}` sans `->` — {FORMS}");
        };
        let class_ok = (class.starts_with('L') && class.ends_with(';') && class.len() > 2)
            || (class.starts_with('[') && class.len() > 1);
        if !class_ok {
            bail!("--callgraph : classe `{class}` invalide, descripteur Dalvik attendu — {FORMS}");
        }
        let (name, descriptor) = match rest.find('(') {
            Some(at) => (&rest[..at], Some(&rest[at..])),
            None => (rest, None),
        };
        if name.is_empty() {
            bail!("--callgraph : nom de méthode vide — {FORMS}");
        }
        if let Some(d) = descriptor {
            if !d.contains(')') || d.ends_with(')') {
                bail!("--callgraph : descripteur `{d}` incomplet — {FORMS}");
            }
        }
        Ok(MethodQuery {
            class: class.to_string(),
            name: name.to_string(),
            descriptor: descriptor.map(str::to_string),
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SliceParams {
    pub depth: usize,
    pub direction: SliceDirection,
    pub max_nodes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RootStage {
    Manifest,
    Heuristic,
    Dyn,
    Ui,
    Clinit,
}

impl RootStage {
    pub fn as_str(self) -> &'static str {
        match self {
            RootStage::Manifest => "manifest",
            RootStage::Heuristic => "heuristic",
            RootStage::Dyn => "dyn",
            RootStage::Ui => "ui",
            RootStage::Clinit => "clinit",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct InputInfo {
    pub path: String,
    /// SHA-256 du fichier passé en argument (le conteneur, pour un XAPK).
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<ContainerInfo>,
}

#[derive(Debug, Serialize)]
pub struct QueryInfo {
    pub method: String,
    pub depth: usize,
    pub direction: SliceDirection,
    pub max_nodes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DescriptorForm {
    Full,
    Shorty,
}

#[derive(Debug, Serialize)]
pub struct MethodInfo {
    pub signature: String,
    pub class: String,
    pub name: String,
    pub descriptor: String,
    pub descriptor_form: DescriptorForm,
    pub dex: Option<String>,
    pub dex_sha256: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub shadowed_in: Vec<DexOrigin>,
}

#[derive(Debug, Serialize)]
pub struct TargetInfo {
    pub found: bool,
    pub nodes: Vec<MethodInfo>,
    pub descriptor_matches: Option<bool>,
    pub overloads_merged: bool,
    pub defined_descriptors: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct RootsInfo {
    pub roots_mode: RootsMode,
    pub target_is_root: bool,
    pub target_root_stage: Option<RootStage>,
    pub reachable_from_roots: bool,
    pub paths: Vec<Vec<String>>,
}

#[derive(Debug, Serialize)]
pub struct ReportNode {
    #[serde(flatten)]
    pub method: MethodInfo,
    pub distance: i64,
    pub side: SliceSide,
    pub root_stage: Option<RootStage>,
    pub external: bool,
}

#[derive(Debug, Serialize)]
pub struct Counts {
    pub nodes: usize,
    pub edges: usize,
    pub by_distance: BTreeMap<i64, usize>,
}

#[derive(Debug, Serialize)]
pub struct CallgraphReport {
    pub mode: &'static str,
    pub input: InputInfo,
    pub query: QueryInfo,
    pub target: TargetInfo,
    pub roots: RootsInfo,
    pub nodes: Vec<ReportNode>,
    pub edges: Vec<SliceEdge>,
    pub counts: Counts,
    pub truncated: bool,
    pub frontier_remaining: usize,
}

/// Methods defined by the DEX files read: (class, name) -> exact descriptors,
/// sorted and unique; plus the origin DEX of each class.
struct Defined<'a> {
    descriptors: HashMap<&'a str, HashMap<&'a str, Vec<&'a str>>>,
    origins: &'a HashMap<String, Vec<DexOrigin>>,
}

impl<'a> Defined<'a> {
    fn new(f: &'a ApkFeatures) -> Self {
        let mut descriptors: HashMap<&str, HashMap<&str, Vec<&str>>> = HashMap::new();
        for m in &f.methods {
            descriptors
                .entry(m.class.as_str())
                .or_default()
                .entry(m.name.as_str())
                .or_default()
                .push(m.descriptor.as_str());
        }
        for d in descriptors.values_mut().flat_map(HashMap::values_mut) {
            d.sort_unstable();
            d.dedup();
        }
        Defined {
            descriptors,
            origins: &f.class_origins,
        }
    }

    fn of(&self, class: &str, name: &str) -> Option<&Vec<&'a str>> {
        self.descriptors.get(class)?.get(name)
    }

    /// The defined descriptor if it is unique and compatible with the graph's,
    /// otherwise the graph's.
    fn descriptor(&self, m: &MethodRef) -> (String, DescriptorForm) {
        let defs = self.of(&m.class, &m.name);
        let descriptor = match defs.map(Vec::as_slice) {
            Some([only]) if descriptor_matches(&m.descriptor, only) => only.to_string(),
            _ => m.descriptor.clone(),
        };
        let form = if defs.is_some_and(|d| d.contains(&descriptor.as_str())) {
            DescriptorForm::Full
        } else {
            DescriptorForm::Shorty
        };
        (descriptor, form)
    }

    fn signature(&self, m: &MethodRef) -> String {
        format!("{}->{}{}", m.class, m.name, self.descriptor(m).0)
    }

    fn is_defined(&self, m: &MethodRef) -> bool {
        self.of(&m.class, &m.name).is_some()
    }

    fn info(&self, m: &MethodRef) -> MethodInfo {
        let (descriptor, descriptor_form) = self.descriptor(m);
        let origins: &[DexOrigin] = if self.is_defined(m) {
            self.origins.get(&m.class).map_or(&[][..], Vec::as_slice)
        } else {
            &[]
        };
        MethodInfo {
            signature: format!("{}->{}{}", m.class, m.name, descriptor),
            class: m.class.clone(),
            name: m.name.clone(),
            descriptor,
            descriptor_form,
            dex: origins.first().map(|o| o.dex.clone()),
            dex_sha256: origins.first().map(|o| o.dex_sha256.clone()),
            shadowed_in: origins.iter().skip(1).cloned().collect(),
        }
    }
}

/// Étage le plus précoce où chaque nœud est racine.
fn root_stages(roots: &OrphanRoots) -> HashMap<NodeIndex, RootStage> {
    let first = match roots.mode {
        RootsMode::Manifest => RootStage::Manifest,
        RootsMode::Heuristic => RootStage::Heuristic,
    };
    let mut stages = HashMap::new();
    for (set, stage) in [
        (&roots.base, first),
        (&roots.with_dyn, RootStage::Dyn),
        (&roots.with_ui, RootStage::Ui),
        (&roots.all, RootStage::Clinit),
    ] {
        for &n in set {
            stages.entry(n).or_insert(stage);
        }
    }
    stages
}

pub fn build(
    parsed: &ParsedApk,
    roots: &OrphanRoots,
    method: &str,
    query: &MethodQuery,
    p: SliceParams,
    input: InputInfo,
) -> CallgraphReport {
    let cg = &parsed.call_graph;
    let exact = cg.resolve_exact(&query.class, &query.name, query.descriptor.as_deref());
    let stages = root_stages(roots);

    let defined = Defined::new(&parsed.features);
    let defined_descriptors: Vec<String> = defined
        .of(&query.class, &query.name)
        .map(|d| d.iter().map(|s| s.to_string()).collect())
        .unwrap_or_default();

    let slice = cg.slice(&exact.nodes, p.depth, p.direction, p.max_nodes);
    let reach = cg.root_paths(&exact.nodes, &roots.all, MAX_ROOT_PATHS);
    let target_root_stage = exact.nodes.iter().find_map(|n| stages.get(n).copied());

    // Two graph signatures differ before their `(`: swapping the descriptor
    // keeps the order of nodes, edges and roots.paths.
    let renamed: HashMap<String, String> = cg
        .graph
        .node_weights()
        .map(|m| (m.signature(), defined.signature(m)))
        .collect();
    let resign = |s: String| renamed.get(&s).cloned().unwrap_or(s);

    let target_nodes: Vec<MethodInfo> = exact
        .nodes
        .iter()
        .map(|&n| defined.info(&cg.graph[n]))
        .collect();

    let mut by_distance: BTreeMap<i64, usize> = BTreeMap::new();
    let nodes: Vec<ReportNode> = slice
        .nodes
        .into_iter()
        .map(|n| {
            *by_distance.entry(n.distance).or_insert(0) += 1;
            let m = &cg.graph[n.index];
            ReportNode {
                root_stage: stages.get(&n.index).copied(),
                external: !defined.is_defined(m),
                method: defined.info(m),
                distance: n.distance,
                side: n.side,
            }
        })
        .collect();
    let edges: Vec<SliceEdge> = slice
        .edges
        .into_iter()
        .map(|e| SliceEdge {
            from: resign(e.from),
            to: resign(e.to),
            callsite_offset: e.callsite_offset,
        })
        .collect();
    let paths: Vec<Vec<String>> = reach
        .paths
        .into_iter()
        .map(|p| p.into_iter().map(&resign).collect())
        .collect();

    CallgraphReport {
        mode: "callgraph",
        input,
        query: QueryInfo {
            method: method.to_string(),
            depth: p.depth,
            direction: p.direction,
            max_nodes: p.max_nodes,
        },
        target: TargetInfo {
            found: !target_nodes.is_empty(),
            nodes: target_nodes,
            descriptor_matches: exact.descriptor_matches,
            overloads_merged: true,
            defined_descriptors,
        },
        roots: RootsInfo {
            roots_mode: roots.mode,
            target_is_root: target_root_stage.is_some(),
            target_root_stage,
            reachable_from_roots: reach.reachable,
            paths,
        },
        counts: Counts {
            nodes: nodes.len(),
            edges: edges.len(),
            by_distance,
        },
        nodes,
        edges,
        truncated: slice.truncated,
        frontier_remaining: slice.frontier_remaining,
    }
}

/// Message stderr quand la cible n'est pas un nœud du graphe.
pub fn not_found_message(r: &CallgraphReport) -> String {
    let why = if r.target.defined_descriptors.is_empty() {
        NO_DEFINITION.to_string()
    } else {
        format!(
            "méthode définie dans le DEX ({}) mais sans aucune arête : elle n'appelle rien de \
             résolu et aucune instruction invoke-* ne la référence",
            r.target.defined_descriptors.join(", ")
        )
    };
    format!(
        "[callgraph] {} : pas un nœud du graphe d'appel — {why}. Tranche vide, code de sortie 0 \
         (--callgraph --legend : « pas d'arête » n'est pas une preuve d'absence d'appel).",
        r.query.method
    )
}

/// Niveau d'une arête pour le résumé texte : distance de l'extrémité la plus
/// éloignée de la cible, celle de l'appelant à égalité.
fn edge_levels(r: &CallgraphReport) -> BTreeMap<i64, usize> {
    let dist: HashMap<&str, i64> = r
        .nodes
        .iter()
        .map(|n| (n.method.signature.as_str(), n.distance))
        .collect();
    let mut levels = BTreeMap::new();
    for e in &r.edges {
        let (Some(&f), Some(&t)) = (dist.get(e.from.as_str()), dist.get(e.to.as_str())) else {
            continue;
        };
        let level = if t.abs() > f.abs() { t } else { f };
        *levels.entry(level).or_insert(0) += 1;
    }
    levels
}

/// `  [classes.dex]`, or `  [classes.dex; shadows classes3.dex]`; empty for an
/// external node.
fn dex_suffix(n: &MethodInfo) -> String {
    let Some(dex) = &n.dex else {
        return String::new();
    };
    if n.shadowed_in.is_empty() {
        return format!("  [{dex}]");
    }
    let shadowed: Vec<&str> = n.shadowed_in.iter().map(|o| o.dex.as_str()).collect();
    format!("  [{dex}; shadows {}]", shadowed.join(", "))
}

pub fn render_text(r: &CallgraphReport) -> String {
    let q = &r.query;
    let (method, depth, max_nodes) = (&q.method, q.depth, q.max_nodes);
    let direction = q.direction.as_str();
    let mut out: Vec<String> = Vec::new();
    out.push(format!("== Tranche du graphe d'appel : {method} ==\n"));
    out.push(format!("Entrée              {}", r.input.path));
    out.push(format!("SHA-256             {}", r.input.sha256));
    if let Some(c) = &r.input.container {
        let (entry, sha256) = (&c.base_entry, &c.base_sha256);
        out.push(format!("Base analysé        {entry}  {sha256}"));
    }
    out.push(format!(
        "Requête             profondeur {depth}  sens {direction}  plafond {max_nodes}"
    ));

    out.push(String::from("\nCible"));
    match r.target.nodes.first() {
        Some(n) => out.push(format!(
            "  nœud              {}{}",
            n.signature,
            dex_suffix(n)
        )),
        None => out.push(String::from(
            "  nœud              INTROUVABLE dans le graphe",
        )),
    }
    let matches = match r.target.descriptor_matches {
        None => "sans objet",
        Some(true) => "oui",
        Some(false) => "NON",
    };
    out.push(format!("  descripteur       {matches}"));
    let defined = if r.target.defined_descriptors.is_empty() {
        String::from("aucun")
    } else {
        r.target.defined_descriptors.join(", ")
    };
    out.push(format!("  défini(s) au DEX  {defined}"));
    out.push(String::from(
        "  surcharges        fusionnées (nœud indexé sur classe->nom)",
    ));

    let (n_nodes, n_edges) = (r.counts.nodes, r.counts.edges);
    out.push(format!(
        "\nTranche             {n_nodes} nœuds, {n_edges} arêtes"
    ));
    let levels = edge_levels(r);
    out.push(String::from("  distance  nœuds  arêtes"));
    for (d, n) in &r.counts.by_distance {
        let e = levels.get(d).copied().unwrap_or(0);
        out.push(format!("  {d:>8}  {n:>5}  {e:>6}"));
    }
    let frontier = r.frontier_remaining;
    if r.truncated {
        out.push(format!(
            "  TRONQUÉE à {max_nodes} nœuds — {frontier} nœud(s) restaient à la frontière"
        ));
    } else {
        out.push(format!("  complète jusqu'à la profondeur {depth}"));
    }

    let mode = r.roots.roots_mode.as_str();
    out.push(format!("\nRacines             régime {mode}"));
    let stage = match r.roots.target_root_stage {
        Some(st) => format!("oui ({})", st.as_str()),
        None => String::from("non"),
    };
    out.push(format!("  cible racine      {stage}"));
    let reachable = if r.roots.reachable_from_roots {
        "oui"
    } else {
        "non"
    };
    out.push(format!("  atteignable       {reachable}"));
    if !r.roots.paths.is_empty() {
        out.push(format!("  chemins ({}) :", r.roots.paths.len()));
        for (i, p) in r.roots.paths.iter().enumerate() {
            out.push(format!("    [{i}] {}", p.join("  ->  ")));
        }
    }
    out.push(NO_EDGE_NOTE.to_string());
    out.join("\n")
}

pub fn legend() -> &'static str {
    "\
Tranche du graphe d'appel autour d'une méthode (--callgraph)

CE QU'EST UNE ARÊTE
Une arête A -> B est une instruction invoke-* du bytecode de A dont l'opérande method@idx se
résout, dans la table method_ids du DEX, en B. Une arête par instruction : deux appels de A vers
B donnent deux arêtes, chacune avec son offset. Opcodes retenus : invoke-virtual, invoke-super,
invoke-direct, invoke-static, invoke-interface, leurs formes /range, et invoke-polymorphic — dont
la cible est la méthode signature-polymorphe référencée (MethodHandle;->invoke, invokeExact, ou une
méthode de VarHandle), jamais la méthode visée par le handle. invoke-custom porte un callsite@ et
non un method@ : il ne produit aucune arête.

B est la méthode RÉFÉRENCÉE, telle que l'écrit l'instruction : classe et nom du method_id, sans
résolution par la hiérarchie de classes. Si l'instruction référence Lapp/Fille;->m alors que m
n'est défini que dans Lapp/Mere;, l'arête va vers le nœud Lapp/Fille;->m, et ce nœud n'est pas
relié à Lapp/Mere;->m.

CE QUE LE GRAPHE NE CONTIENT PAS
- Le dispatch virtuel et d'interface : invoke-virtual Base;->m ou invoke-interface I;->m pointe
  vers Base;->m ou I;->m, jamais vers les redéfinitions ni les implémentations.
- Les rappels par le framework : Thread.start -> run, Handler.post -> run, AsyncTask.execute ->
  doInBackground, callbacks de cycle de vie, listeners. L'appel au framework est une arête ; le
  rappel vers le code de l'application n'en est pas une. Les racines (plus bas) en compensent une
  partie, pas les arêtes.
- La réflexion : Method.invoke est une arête vers Ljava/lang/reflect/Method;->invoke, jamais vers
  la méthode invoquée ; de même pour Class.forName, newInstance, Constructor.newInstance.
- Les appels construits dynamiquement : MethodHandle, invoke-custom, code chargé à l'exécution
  (DexClassLoader & cie).
- Le natif : une méthode native n'a pas de bytecode, donc aucune arête sortante ; les rappels JNI
  du natif vers Java (CallVoidMethod…) ne sont pas vus.
- Les méthodes sans aucune arête : une méthode définie qui n'appelle rien de résolu et que rien
  n'appelle n'est pas un nœud. found=false ne veut donc pas dire « absente du DEX » —
  defined_descriptors le dit.
- Les méthodes au bytecode indécodable : une seule instruction rejetée par le décodeur retire
  TOUTES les arêtes sortantes de la méthode (journal « decode failed »). Un method@idx hors de la
  table est ignoré (journal debug « unresolved method ref »), une classe illisible est sautée
  (« skip unreadable class »).
- Pour un XAPK, seul le base APK est lu : les DEX des splits n'entrent pas dans le graphe.

⚠️ « PAS D'ARÊTE » N'EST PAS UNE PREUVE D'ABSENCE D'APPEL. Chaque point de la liste ci-dessus est
un appel réel sans arête. Une tranche vide côté appelants dit « aucune instruction invoke-* ne
référence directement cette méthode », pas « jamais appelée ».

OVERLOADS_MERGED (toujours true)
Les nœuds sont indexés sur classe->nom, pas sur la signature complète. Le descripteur d'une même
méthode diffère entre sa vue appelante (types exacts) et sa vue appelée (paramètres en shorty) :
indexer sur la signature dédoublait chaque méthode et coupait le graphe. Conséquence : toutes les
surcharges d'un nom sont UN nœud. Ses appelants sont ceux de toutes les surcharges, ses appelés
ceux de toutes les surcharges ; une tranche sur m(I)V inclut les appels à m(Ljava/lang/String;)V.
Le callsite_offset d'une arête sortante de ce nœud est relatif au code de l'une des surcharges,
sans dire laquelle.

CIBLE
target.found          La méthode est un nœud du graphe. Résolution EXACTE : égalité de la classe
                      et du nom, aucune sous-chaîne (contrairement à --probe). Au plus un nœud,
                      puisque la clé est classe->nom.
target.nodes          The resolved node, with the same fields as a node in nodes except
                      distance, side, root_stage and external (see NŒUDS).
target.descriptor_matches
                      null    la requête n'avait pas de descripteur, ou la cible est introuvable.
                      true    the requested descriptor is the one the graph kept for the node (see
                              descriptor), or reduces to it once its parameters are brought to
                              shorty. In that second case, two overloads differing only by object
                              types are indistinguishable.
                      false   ni l'un ni l'autre. Ne dit PAS que la surcharge demandée n'existe
                              pas : le nœud fusionne les surcharges et n'en porte qu'un descripteur.
target.overloads_merged
                      Voir OVERLOADS_MERGED.
target.defined_descriptors
                      Descripteurs EXACTS des méthodes de cette classe et de ce nom définies par
                      le DEX lu (class_def_item), triés. C'est la réponse à « cette surcharge
                      existe-t-elle ». Vide : rien de ce nom n'est défini dans cette classe.

ENTRÉE
input.path            Le fichier passé en argument.
input.sha256          SHA-256 complet de ce fichier.
input.container       Présent pour un XAPK seulement : le conteneur, et surtout base_sha256, le
                      SHA-256 du base APK effectivement analysé.

RACINES
Les mêmes que --orphan-audit, en quatre étages cumulatifs.
roots.roots_mode      manifest    composants déclarés au manifeste, avec leurs super-classes et
                                  sous-classes définies dans l'application, × callbacks de cycle
                                  de vie (onCreate, onReceive, run…).
                      heuristic   aucun composant déclaré (DEX brut, ou manifeste qui n'a rien
                                  donné) : tout nœud dont le nom est un callback de cycle de vie
                                  est racine, quelle que soit sa classe. Sur-approximation ; ne
                                  pas comparer à une mesure faite sous manifest.
root_stage            Étage le plus précoce où le nœud est racine ; null s'il ne l'est à aucun.
                      manifest, heuristic   étage 1, nommé d'après roots_mode ;
                      dyn       classe de composant atteinte dynamiquement (registerReceiver,
                                startActivity, new Intent(ctx, X.class), Class.forName…) ×
                                callbacks de cycle de vie ;
                      ui        handler UI résolu (onClick et apparentés, cf. ui_callbacks) ;
                      clinit    initialiseur statique <clinit>.
roots.target_is_root  La cible est elle-même racine ; target_root_stage dit à quel étage.
roots.reachable_from_roots
                      Au moins une racine atteint la cible en suivant les arêtes, dans TOUT le
                      graphe, pas seulement dans la tranche.
roots.paths           Au plus 10 chemins, un par racine, racines les plus proches d'abord (à
                      distance égale, ordre des signatures). Chaque chemin est le plus court
                      depuis sa racine et peut traverser des nœuds hors de la tranche. Une cible
                      racine a pour chemin [cible].
                      Elements are signatures, built like the nodes' signature field.

NŒUDS
signature             <class>-><name><descriptor>. The same string is used as from / to in edges
                      and as an element of roots.paths: joins are exact string equality.
descriptor            If the class and name have exactly ONE descriptor defined by the DEX files
                      read (see target.defined_descriptors), and the descriptor kept by the graph
                      is that one or reduces to it in shorty: that defined, full descriptor.
                      Otherwise — external node, merged overloads, or a graph descriptor that does
                      not reduce to it (inherited method referenced through a subclass defining
                      another overload) — the descriptor kept by the graph: the one from the
                      method's FIRST appearance, exact if it first appeared as a caller,
                      parameters in shorty (objects and arrays reduced to L, exact return) if it
                      first appeared as a callee.
descriptor_form       full     descriptor is one of the exact descriptors the DEX files read define
                               for this class and name. With a single definition, it is an
                               anchor's `method` as is; with several (merged overloads), it is
                               one of them, without saying which one the edges target.
                      shorty   any other case: descriptor taken from an invoke-* instruction,
                               parameters in shorty. An external node is always shorty, even when,
                               lacking object or array parameters, the shorty form equals the full
                               form.
dex                   DEX defining the node's class: archive entry name, verbatim
                      (`classes2.dex`, `/` not flattened), or path of the raw DEX given as
                      argument. For an XAPK the DEX comes from the base APK: this is the entry
                      name inside that base (whose SHA-256 is input.container.base_sha256), not
                      inside the container. If several DEX files define the class, the first in
                      ART load order: classes.dex, classes2.dex, classes3.dex…; a name outside
                      that sequence (classes1.dex, classes02.dex…) comes after, by name. null for
                      an external node.
dex_sha256            Full SHA-256 (64 lowercase hex) of the bytes of the DEX named by dex. null
                      for an external node.
shadowed_in           Present only when more than one DEX defines the class: the other DEX files
                      defining it, {dex, dex_sha256}, in the same order. The definition in dex
                      shadows these.
distance              Sauts d'appel jusqu'à la cible, par le plus court chemin dans le sens
                      considéré : négatif côté appelants (-1 = appelle directement la cible),
                      positif côté appelés (+1 = appelé directement par la cible), 0 pour la cible.
side                  target   la cible.
                      caller   atteint seulement en remontant les appelants.
                      callee   atteint seulement en descendant les appelés.
                      both     atteint dans les deux sens (un cycle passe par la cible). distance
                               garde la plus petite valeur absolue ; à égalité, celle d'appelant.
root_stage            Voir RACINES.
external              Aucune méthode de cette classe et de ce nom n'est définie par le DEX lu :
                      framework, bibliothèque absente, DEX d'un split ou chargé à l'exécution — ou
                      méthode héritée référencée via une sous-classe (voir CE QU'EST UNE ARÊTE).
                      Un nœud external n'a jamais d'arête sortante.
                      An external node never has dex or dex_sha256.

ARÊTES
from, to              Signatures de l'appelant et de l'appelé.
                      Identical to the signature field of their nodes.
callsite_offset       Offset de l'instruction invoke-* dans le code de l'appelant, en OCTETS depuis
                      le début de insns : le même que la première colonne de --disasm, ici en
                      décimal (--disasm l'imprime en hexadécimal). Diviser par 2 pour l'adresse en
                      unités de code de 16 bits qu'affiche baksmali.
Sont rendues toutes les arêtes dont les DEUX extrémités sont retenues, y compris celles qui ne
relient pas deux niveaux successifs (entre deux appelants, d'un appelé vers un appelant), une par
call site, sans dédoublonnage. Une arête vers un nœud hors tranche n'est pas rendue.

COMPTEURS ET PLAFOND
counts.nodes, counts.edges
                      Tailles de nodes et edges.
counts.by_distance    Nœuds par distance.
truncated             Le parcours s'est arrêté sur --callgraph-max-nodes (cible comprise) avant
                      d'épuiser la profondeur demandée. Parcours en largeur, appelants et appelés
                      entrelacés niveau par niveau : les nœuds retenus sont les plus proches. La
                      profondeur seule ne tronque jamais : ce qui est au-delà de
                      --callgraph-depth n'est ni retenu ni compté.
frontier_remaining    À la coupure, nombre de nœuds distincts non retenus, voisins directs (dans le
                      sens parcouru) d'un nœud retenu dont l'exploration n'était pas terminée.
                      Borne inférieure de ce qui manque : rien n'est compté au-delà de cette
                      frontière. 0 si truncated=false.

SORTIE TEXTE
Target node line: signature, then `[<dex>]` if the target is defined, or
`[<dex>; shadows <dex>, …]` if its class has shadowed_in. Nothing for an external target.
Colonne arêtes : chaque arête est comptée une fois, au niveau de son extrémité la plus éloignée de
la cible (en valeur absolue ; à égalité, celui de l'appelant).

found=false n'est pas une erreur : code de sortie 0, nodes et edges vides, raison sur stderr."
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfg::CallGraph;
    use sha2::{Digest, Sha256};

    const RECEIVER: &str = "Lcom/x/R;";
    const LAMBDA_FULL: &str = "Lcom/x/R;->lambda$onReceive$0(JLandroid/content/Context;)V";
    const ON_RECEIVE: &str =
        "Lcom/x/R;->onReceive(Landroid/content/Context;Landroid/content/Intent;)V";
    const LOG_D: &str = "Landroid/util/Log;->d(LL)I";

    fn mref(class: &str, name: &str, descriptor: &str) -> MethodRef {
        MethodRef {
            class: class.into(),
            name: name.into(),
            descriptor: descriptor.into(),
        }
    }

    fn origin(dex: &str) -> DexOrigin {
        DexOrigin {
            dex: dex.into(),
            dex_sha256: format!("{:x}", Sha256::digest(dex.as_bytes())),
        }
    }

    /// `Lcom/x/R;` defined in classes.dex and classes2.dex. The lambda only
    /// appears in the graph as a callee, hence as shorty `(JL)V`.
    fn report() -> CallgraphReport {
        let on_receive = mref(
            RECEIVER,
            "onReceive",
            "(Landroid/content/Context;Landroid/content/Intent;)V",
        );
        let lambda_full = mref(
            RECEIVER,
            "lambda$onReceive$0",
            "(JLandroid/content/Context;)V",
        );
        let mut call_graph = CallGraph::new();
        call_graph.add_call(
            on_receive.clone(),
            mref(RECEIVER, "lambda$onReceive$0", "(JL)V"),
            4,
        );
        call_graph.add_call(
            lambda_full.clone(),
            mref("Landroid/util/Log;", "d", "(LL)I"),
            8,
        );

        let mut features = ApkFeatures::default();
        for _ in 0..2 {
            features.methods.push(on_receive.clone());
            features.methods.push(lambda_full.clone());
        }
        features.class_origins.insert(
            RECEIVER.into(),
            vec![origin("classes.dex"), origin("classes2.dex")],
        );
        let parsed = ParsedApk {
            features,
            call_graph,
        };
        let root = parsed
            .call_graph
            .resolve_exact(RECEIVER, "onReceive", None)
            .nodes;
        let roots = OrphanRoots {
            mode: RootsMode::Heuristic,
            base: root.clone(),
            with_dyn: root.clone(),
            with_ui: root.clone(),
            all: root,
        };
        let method = "Lcom/x/R;->lambda$onReceive$0";
        build(
            &parsed,
            &roots,
            method,
            &MethodQuery::parse(method).unwrap(),
            SliceParams {
                depth: 2,
                direction: SliceDirection::Both,
                max_nodes: 100,
            },
            InputInfo {
                path: "x.apk".into(),
                sha256: "0".repeat(64),
                container: None,
            },
        )
    }

    fn node<'r>(r: &'r CallgraphReport, signature: &str) -> &'r ReportNode {
        r.nodes
            .iter()
            .find(|n| n.method.signature == signature)
            .unwrap_or_else(|| panic!("{signature} missing from nodes"))
    }

    #[test]
    fn defined_node_carries_dex_and_sha256() {
        let r = report();
        let n = node(&r, LAMBDA_FULL);
        assert!(!n.external);
        assert_eq!(n.method.dex.as_deref(), Some("classes.dex"));
        let sha = n.method.dex_sha256.as_deref().unwrap();
        assert_eq!(sha.len(), 64);
        assert!(sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(sha, origin("classes.dex").dex_sha256);
    }

    #[test]
    fn external_node_has_no_dex() {
        let r = report();
        let n = node(&r, LOG_D);
        assert!(n.external);
        assert_eq!(n.method.dex, None);
        assert_eq!(n.method.dex_sha256, None);
        assert!(n.method.shadowed_in.is_empty());
        assert_eq!(n.method.descriptor_form, DescriptorForm::Shorty);

        let json = serde_json::to_value(&r).unwrap();
        let log = json["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["signature"] == LOG_D)
            .unwrap();
        assert!(log["dex"].is_null());
        assert!(log.get("shadowed_in").is_none());
    }

    #[test]
    fn unique_descriptor_callee_is_full_everywhere() {
        let r = report();
        let n = node(&r, LAMBDA_FULL);
        assert_eq!(n.method.descriptor, "(JLandroid/content/Context;)V");
        assert_eq!(n.method.descriptor_form, DescriptorForm::Full);
        assert_eq!(r.target.nodes[0].signature, LAMBDA_FULL);
        assert_eq!(r.target.nodes[0].descriptor_form, DescriptorForm::Full);

        assert!(r
            .edges
            .iter()
            .any(|e| e.from == ON_RECEIVE && e.to == LAMBDA_FULL));
        assert!(r
            .edges
            .iter()
            .any(|e| e.from == LAMBDA_FULL && e.to == LOG_D));
        let signatures: Vec<&str> = r
            .nodes
            .iter()
            .map(|n| n.method.signature.as_str())
            .collect();
        for e in &r.edges {
            assert!(signatures.contains(&e.from.as_str()), "{}", e.from);
            assert!(signatures.contains(&e.to.as_str()), "{}", e.to);
        }
        assert_eq!(
            r.roots.paths,
            vec![vec![ON_RECEIVE.to_string(), LAMBDA_FULL.to_string()]]
        );
        assert!(!render_text(&r).contains("(JL)V"));
    }

    #[test]
    fn class_in_two_dex_keeps_first_and_shadows_other() {
        let r = report();
        let n = node(&r, LAMBDA_FULL);
        assert_eq!(n.method.dex.as_deref(), Some("classes.dex"));
        assert_eq!(n.method.shadowed_in, vec![origin("classes2.dex")]);
        assert!(render_text(&r).contains(&format!(
            "{LAMBDA_FULL}  [classes.dex; shadows classes2.dex]"
        )));

        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(
            json["target"]["nodes"][0]["shadowed_in"][0]["dex"],
            "classes2.dex"
        );
    }

    #[test]
    fn requete_avec_et_sans_descripteur() {
        let full = "Lcom/x/Y;->run(Ljava/lang/String;)V";
        let q = MethodQuery::parse(full).unwrap();
        assert_eq!(q.class, "Lcom/x/Y;");
        assert_eq!(q.name, "run");
        assert_eq!(q.descriptor.as_deref(), Some("(Ljava/lang/String;)V"));

        let q = MethodQuery::parse("Lcom/x/Y;-><init>").unwrap();
        assert_eq!(q.name, "<init>");
        assert_eq!(q.descriptor, None);
    }

    #[test]
    fn requete_invalide_refusee() {
        assert!(MethodQuery::parse("com.x.Y.run").is_err());
        assert!(MethodQuery::parse("Lcom/x/Y->run").is_err());
        assert!(MethodQuery::parse("Lcom/x/Y;->").is_err());
        assert!(MethodQuery::parse("Lcom/x/Y;->run(I").is_err());
        assert!(MethodQuery::parse("Lcom/x/Y;->run(I)").is_err());
    }
}
