//! The deployment file: where a federation runs. It names each node, and the roles and members the
//! node runs. The operator writes it, and it stays outside every snapshot, so moving a member to
//! another node changes this one file and no declaration.
//!
//! ```json
//! {
//!   "deployment": "web_on_two_nodes",
//!   "manifest": "web.1@signed_federated.0:manifest",
//!   "nodes": {
//!     "front": {
//!       "roles": ["boundary", "worker", "evidence_store", "signer"],
//!       "members": ["web_contacts", "web_mail_client"],
//!       "link": "192.0.2.10:7980",
//!       "store": "snapshots", "data": "data", "evidence": "evidence", "fuel": 1000000,
//!       "pages": {"address": "127.0.0.1:7879", "signin_mail": "data/platform/signin.secrets"}
//!     }
//!   }
//! }
//! ```
//!
//! **The manifest pins every release,** so the file names none. A path is relative to the file.
//!
//! **A node refuses a file it cannot follow whole:** an entry the format leaves out, a member no node
//! runs or two nodes run, a member the manifest does not pin, a role the platform does not declare or
//! that no node runs, and several nodes without a link address each. Only a node with the `boundary`
//! role opens pages.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use pgc_ri2_snapshot_format::{names, Map, Value};

use crate::link::Link;
use crate::{federated, manifest_of, promises, Asker, Snapshot};

#[path = "../../checks/src/json.rs"]
mod json;

/// Where a node shows its pages, and what the pages need.
#[derive(Debug, Clone)]
pub struct Pages {
    pub address: SocketAddr,
    pub signin_mail: Option<PathBuf>,
    pub outbox: Option<PathBuf>,
    pub guide: Option<PathBuf>,
}

/// One node of the deployment.
#[derive(Debug, Clone)]
pub struct Node {
    pub name: String,
    pub roles: Vec<String>,
    pub members: Vec<String>,
    /// Where the node takes the links of other nodes' members.
    pub link: Option<SocketAddr>,
    pub pages: Option<Pages>,
    pub store: PathBuf,
    pub data: PathBuf,
    pub evidence: PathBuf,
    pub fuel: u64,
}

/// A deployment, read for one of its nodes.
pub struct Deployment {
    pub name: String,
    /// The node this process runs.
    pub here: Node,
    pub others: Vec<Node>,
    /// The sealed manifest's folder, and its declaration.
    pub manifest: PathBuf,
    pub decl: Value,
}

fn exact(at: &str, m: &Map, required: &[&str], optional: &[&str]) -> Result<(), String> {
    if let Some((k, _)) = m.0.iter().find(|(k, _)| !required.contains(&k.as_str()) && !optional.contains(&k.as_str())) {
        return Err(format!("{at} holds {k}, which a deployment file does not take"));
    }
    match required.iter().find(|k| m.get(k).is_none()) {
        Some(k) => Err(format!("{at} leaves out {k}")),
        None => Ok(()),
    }
}

fn text(at: &str, m: &Map, k: &str) -> Result<String, String> {
    m.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from).ok_or_else(|| format!("{at}: {k} is no text"))
}

fn address(at: &str, k: &str, given: &str) -> Result<SocketAddr, String> {
    given.parse().map_err(|_| format!("{at}: {k} is {given}, and an address reads <address>:<port>"))
}

fn words(at: &str, m: &Map, k: &str) -> Result<Vec<String>, String> {
    let list = match m.get(k) {
        Some(Value::List(l)) => l,
        _ => return Err(format!("{at}: {k} is no list")),
    };
    let out: Vec<String> = list.iter().filter_map(|v| v.as_str().map(String::from)).collect();
    if out.len() != list.len() || out.iter().enumerate().any(|(i, w)| out[..i].contains(w)) {
        return Err(format!("{at}: {k} lists something twice, or something that is no name"));
    }
    Ok(out)
}

fn node(name: &str, v: &Value, base: &Path) -> Result<Node, String> {
    let at = format!("node {name}");
    let m = v.as_map().ok_or_else(|| format!("{at} is no mapping"))?;
    exact(&at, m, &["roles", "members", "store", "data", "evidence", "fuel"], &["link", "pages"])?;
    let path = |m: &Map, k: &str| text(&at, m, k).map(|p| base.join(p));
    let pages = match m.get("pages") {
        None => None,
        Some(p) => {
            let p = p.as_map().ok_or_else(|| format!("{at}: pages is no mapping"))?;
            exact(&format!("{at}: pages"), p, &["address"], &["signin_mail", "outbox", "guide"])?;
            let maybe = |k: &str| p.get(k).map(|_| path(p, k)).transpose();
            Some(Pages { address: address(&at, "pages.address", &text(&at, p, "address")?)?, signin_mail: maybe("signin_mail")?, outbox: maybe("outbox")?, guide: maybe("guide")? })
        }
    };
    let fuel = match m.get("fuel") {
        Some(Value::Int(n)) if *n > 0 => *n as u64,
        _ => return Err(format!("{at}: fuel is no whole number above zero")),
    };
    Ok(Node {
        name: name.to_string(), roles: words(&at, m, "roles")?, members: words(&at, m, "members")?,
        link: m.get("link").map(|_| text(&at, m, "link").and_then(|a| address(&at, "link", &a))).transpose()?,
        pages, store: path(m, "store")?, data: path(m, "data")?, evidence: path(m, "evidence")?, fuel,
    })
}

impl Deployment {
    /// Read the file for the node `name`, and refuse a file no node could follow.
    pub fn read(file: &Path, name: &str) -> Result<Deployment, String> {
        let shown = file.display();
        let given = std::fs::read_to_string(file).map_err(|e| format!("the deployment file {shown}: {e}"))
            .and_then(|t| json::read(&t).map_err(|e| format!("the deployment file {shown}: {e}")))?;
        let m = given.as_map().ok_or_else(|| format!("the deployment file {shown} is no mapping"))?;
        exact("the deployment", m, &["deployment", "manifest", "nodes"], &["about"])?;
        let base = file.parent().unwrap_or(Path::new("."));
        let listed = m.get("nodes").and_then(Value::as_map).ok_or("the deployment: nodes is no mapping")?;
        let mut nodes = listed.0.iter().map(|(n, v)| node(n, v, base)).collect::<Result<Vec<_>, _>>()?;
        placed(&nodes)?;
        let here = nodes.iter().position(|n| n.name == name).map(|i| nodes.remove(i))
            .ok_or_else(|| format!("the deployment names no node {name}"))?;
        let wanted = text("the deployment", m, "manifest")?;
        let index = names::read_index(&here.store)?;
        let seal = index.get(&wanted).ok_or_else(|| format!("the store {} holds no {wanted}", here.store.display()))?;
        let manifest = names::locate(&here.store, seal)?;
        let decl = manifest_of(&manifest)?;
        let members: Vec<&str> = decl.at(&["members"]).map(Value::list).unwrap_or(&[]).iter().filter_map(|m| m.str_at(&["domain"])).collect();
        let run: Vec<&String> = here.members.iter().chain(nodes.iter().flat_map(|n| &n.members)).collect();
        if let Some(m) = run.iter().find(|m| !members.contains(&m.as_str())) {
            return Err(format!("the deployment runs {m}, which {wanted} does not pin"));
        }
        if let Some(m) = members.iter().find(|m| !run.iter().any(|r| r == *m)) {
            return Err(format!("{wanted} pins {m}, and no node runs it"));
        }
        Ok(Deployment { name: text("the deployment", m, "deployment")?, here, others: nodes, manifest, decl })
    }

    /// Open each member this node runs, by the seal the manifest pins, and hold the node to the roles
    /// the platform declares and to what it promises about them.
    pub fn members(&self) -> Result<Vec<Snapshot>, String> {
        let mut out = Vec::new();
        for m in &self.here.members {
            let seal = self.decl.at(&["members"]).map(Value::list).unwrap_or(&[]).iter()
                .find(|d| d.str_at(&["domain"]) == Some(m)).and_then(|d| d.str_at(&["seal"])).unwrap_or("");
            out.push(Snapshot::open_complete(&names::locate(&self.here.store, seal)?)?);
        }
        if let Some(snap) = out.first() {
            let declared: Vec<&str> = snap.artifacts.values().filter(|a| a.str_at(&["envelope", "kind"]) == Some("placement"))
                .flat_map(|a| a.at(&["declaration", "roles"]).map(Value::strs).unwrap_or_default()).collect();
            let given = || std::iter::once(&self.here).chain(&self.others);
            if let Some((n, r)) = given().flat_map(|n| n.roles.iter().map(move |r| (n, r))).find(|(_, r)| !declared.contains(&r.as_str())) {
                return Err(format!("node {} takes the role {r}, which the platform does not declare: its roles are {}", n.name, declared.join(", ")));
            }
            if let Some(r) = declared.iter().find(|r| !given().any(|n| n.roles.iter().any(|x| x == *r))) {
                return Err(format!("no node takes the role {r}, which the platform declares"));
            }
            promises::pages(snap, &self.here)?;
        }
        Ok(out)
    }

    /// How a step on this node asks another member: on the node itself, or over the link.
    pub fn asker(&self, members: &[Snapshot], link: Option<&Rc<Link>>) -> Result<Asker, String> {
        let local = federated(&self.manifest, &members.iter().collect::<Vec<_>>(), &self.here.data, &self.here.evidence, self.here.fuel)?;
        Ok(match link {
            Some(l) => Link::asker(l, local),
            None => local,
        })
    }
}

/// Each member runs on one node, a node that runs members takes the roles they need, and several nodes
/// that run members each have a link address.
fn placed(nodes: &[Node]) -> Result<(), String> {
    let mut at: BTreeMap<&str, &str> = BTreeMap::new();
    let working: Vec<&Node> = nodes.iter().filter(|n| !n.members.is_empty()).collect();
    for n in &working {
        for m in &n.members {
            if let Some(first) = at.insert(m, &n.name) {
                return Err(format!("nodes {first} and {} both run {m}, and one worker runs each member", n.name));
            }
        }
        for role in ["worker", "evidence_store"] {
            if !n.roles.iter().any(|r| r == role) {
                return Err(format!("node {} runs members without the role {role}", n.name));
            }
        }
        if working.len() > 1 && n.link.is_none() {
            return Err(format!("node {} names no link address, and members run on {} nodes", n.name, working.len()));
        }
    }
    if working.len() == 1 && working[0].link.is_some() {
        return Err(format!("node {} names a link address, and no other node runs a member", working[0].name));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nodes(text: &str) -> Result<Vec<Node>, String> {
        let v = json::read(text).unwrap();
        let out = v.as_map().unwrap().0.iter().map(|(n, v)| node(n, v, Path::new("/d"))).collect::<Result<Vec<_>, _>>()?;
        placed(&out)?;
        Ok(out)
    }

    fn one(name: &str, members: &str, more: &str) -> String {
        format!(r#""{name}": {{"roles": ["worker", "evidence_store"], "members": [{members}], "store": "s", "data": "d", "evidence": "e", "fuel": 5{more}}}"#)
    }

    #[test]
    fn a_deployment_no_node_could_follow_is_refused() {
        let link = r#", "link": "192.0.2.1:80""#;
        let ok = nodes(&format!("{{{}, {}}}", one("a", r#""x""#, link), one("b", r#""y""#, link))).unwrap();
        assert_eq!((ok.len(), ok[0].data.clone()), (2, PathBuf::from("/d/d")));
        for (text, says) in [
            (format!("{{{}, {}}}", one("a", r#""x""#, link), one("b", r#""x""#, link)), "both run x"),
            (format!("{{{}, {}}}", one("a", r#""x""#, link), one("b", r#""y""#, "")), "names no link address"),
            (format!("{{{}}}", one("a", r#""x""#, link)), "no other node runs a member"),
            (format!("{{{}}}", one("a", r#""x""#, r#", "port": 5"#)), "holds port"),
            (format!("{{{}}}", one("a", r#""x", "x""#, "")), "lists something twice"),
            (format!("{{{}}}", one("a", r#""x""#, "").replace(r#""worker", "#, "")), "without the role worker"),
            (format!("{{{}}}", one("a", r#""x""#, r#", "link": "home""#)), "an address reads"),
        ] {
            let said = nodes(&text).unwrap_err();
            assert!(said.contains(says), "{said}");
        }
    }
}
