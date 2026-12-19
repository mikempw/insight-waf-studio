// Compact, snapshot-specific object graphs. IDs only have meaning within
// one report. A virtual is counted once per object even across cycles and
// diamonds. Ownership labels are independent of request-suite labels.
use super::*;
use checks::Graph;
const OBJECT_LIMIT: usize = 100_000;
const EDGE_LIMIT: usize = 300_000;
const PATH_LIMIT: usize = 250_000;
const WORK_LIMIT: usize = 8_000_000;
type Limited<T> = Result<T, &'static str>;

fn owner(o: &Obj) -> String {
    if !o.repeated {
        if let Some(name) = o
            .fields
            .get("app-service")
            .and_then(Field::val)
            .filter(|s| checks::absolute(s))
        {
            return format!("app-service {name}");
        }
    }
    format!("ltm virtual {}", o.name)
}
#[derive(Default)]
struct Reach {
    virtuals: Vec<usize>,
    apps: Set<usize>,
    example: Vec<usize>,
}
impl Reach {
    fn value(&self) -> Value {
        json!({"virtuals":self.virtuals,"applications":self.apps,"example_path":self.example})
    }
}
struct Snapshot {
    data: Value,
    changes: Map<usize, Reach>,
    affected: Set<usize>,
    applications: Set<usize>,
}
fn snapshot(
    db: &Db,
    graph: &Graph,
    ids: &Map<&str, usize>,
    apps: &Map<String, usize>,
    roots: &Set<usize>,
) -> Limited<Snapshot> {
    let n = ids.len();
    let mut deps = vec![None; n];
    let mut virtuals = Vec::new();
    let mut owners = Map::new();
    for (key, o) in db {
        let id = ids[key.as_str()];
        deps[id] = Some(Vec::new());
        if o.kind == "ltm virtual" {
            let app = apps[&owner(o)];
            virtuals.push((app, id));
            owners.insert(id, app);
        }
    }
    let mut links = 0;
    let mut outside = 0;
    for (target, users) in graph {
        if !db.contains_key(target) {
            outside += users.len();
            continue;
        }
        let id = ids[target.as_str()];
        for user in users {
            if let Some(adj) = ids.get(user.as_str()).and_then(|i| deps[*i].as_mut()) {
                links += 1;
                if links > EDGE_LIMIT {
                    return Err("Dependency map exceeds 300,000 local links in a snapshot.");
                }
                adj.push(id);
            }
        }
    }
    let mut changes: Map<_, _> = roots.iter().map(|&id| (id, Reach::default())).collect();
    let mut affected = Set::new();
    let mut applications = Set::new();
    let mut counts = vec![0usize; n];
    let mut groups = vec![0usize; n];
    let mut last_app = vec![usize::MAX; n];
    let mut visited = vec![usize::MAX; n];
    let mut parent = vec![usize::MAX; n];
    let mut queue = VecDeque::new();
    let mut work = 0;
    let mut pairs = 0;
    let mut visited_apps = Set::new();
    // Grouping makes each app's visits contiguous. Independent traversals
    // prevent unrelated consumers of a common dependency entering the impact.
    virtuals.sort_unstable();
    for (app, server) in virtuals {
        visited_apps.insert(app);
        queue.push_back(server);
        visited[server] = server;
        while let Some(id) = queue.pop_front() {
            counts[id] += 1;
            if last_app[id] != app {
                groups[id] += 1;
                last_app[id] = app;
            }
            if let Some(change) = changes.get_mut(&id) {
                pairs += 1;
                if pairs > PATH_LIMIT {
                    return Err(
                        "More than 250,000 changed object and listener pairs in a snapshot.",
                    );
                }
                affected.insert(server);
                applications.insert(app);
                change.virtuals.push(server);
                change.apps.insert(app);
                if change.example.is_empty() {
                    let mut step = id;
                    while step != server {
                        change.example.push(step);
                        step = parent[step];
                    }
                    change.example.push(server);
                    work += change.example.len();
                }
            }
            let next = deps[id].as_deref().unwrap_or_default();
            work += 1 + next.len();
            if work > WORK_LIMIT {
                return Err(
                    "Dependency map traversal limit reached. Narrow the supplied configuration.",
                );
            }
            for &dep in next {
                if visited[dep] != server {
                    visited[dep] = server;
                    parent[dep] = id;
                    queue.push_back(dep);
                }
            }
        }
    }
    let mut shared = Vec::new();
    let mut cross = 0;
    for (id, count) in counts.into_iter().enumerate() {
        if count > 1 {
            shared.push(json!({"id":id,"virtual_count":count,"application_count":groups[id]}));
            cross += usize::from(groups[id] > 1);
        }
    }
    let data = json!({"dependencies":deps,"owners":owners,"link_count":links,"external_links":outside,
        "virtual_count":owners.len(),"application_count":visited_apps.len(),"shared_count":shared.len(),
        "cross_application_count":cross,"shared":shared});
    Ok(Snapshot {
        data,
        changes,
        affected,
        applications,
    })
}

fn map(
    base: &Db,
    before: &Graph,
    proposed: Option<(&Db, &Graph)>,
    changes: &[Value],
) -> Limited<Value> {
    let state = proposed.map_or(base, |(db, _)| db);
    let keys: Set<_> = base
        .keys()
        .chain(state.keys())
        .map(String::as_str)
        .collect();
    if keys.len() > OBJECT_LIMIT {
        return Err("Dependency map exceeds 100,000 local objects.");
    }
    let ids: Map<_, _> = keys.iter().enumerate().map(|(i, k)| (*k, i)).collect();
    let labels: Set<_> = base
        .values()
        .chain(state.values())
        .filter(|o| o.kind == "ltm virtual")
        .map(owner)
        .collect();
    let apps: Map<_, _> = labels
        .iter()
        .enumerate()
        .map(|(i, k)| (k.clone(), i))
        .collect();
    let mut actions = Map::new();
    if proposed.is_some() {
        for c in changes.iter().filter(|c| c["action"] != "unchanged") {
            if let Some(id) = c["object"].as_str().and_then(|k| ids.get(k)) {
                actions.insert(*id, &c["action"]);
            }
        }
    }
    let roots = actions.keys().copied().collect();
    let a = snapshot(base, before, &ids, &apps, &roots)?;
    let b = proposed
        .map(|(state, g)| snapshot(state, g, &ids, &apps, &roots))
        .transpose()?;
    let mut affected = a.affected;
    let mut impacted = a.applications;
    let mut details = vec![];
    if let Some(b) = &b {
        affected.extend(&b.affected);
        impacted.extend(&b.applications);
        for (id, action) in actions {
            let left = &a.changes[&id];
            let right = &b.changes[&id];
            let servers = left
                .virtuals
                .iter()
                .chain(&right.virtuals)
                .collect::<Set<_>>();
            details.push(json!({"id":id,"action":action,"virtual_count":servers.len(),
                "application_count":left.apps.union(&right.apps).count(),"before":left.value(),"after":right.value()}))
        }
    }
    let direct = affected.intersection(&roots).count();
    let mut result = json!({
        "status":if b.is_some(){"COMPARED"}else{"BASELINE"},
        "objects":keys,"applications":labels,"changes":details,
        "affected_virtuals":affected,"affected_applications":impacted,
        "virtual_count":affected.len(),"application_count":impacted.len(),
        "direct":direct,"indirect":affected.len()-direct,
        "scope":"Potential configuration impact through modeled local references only. Unknown references, implicit defaults and dynamic behavior can hide dependencies."
    });
    result["before"] = a.data;
    result["after"] = b.map_or(Value::Null, |b| b.data);
    Ok(result)
}
pub(super) fn attach(
    report: &mut Value,
    base: &Db,
    before: &Graph,
    proposed: Option<(&Db, &Graph)>,
) {
    let changes = report["changes"].as_array().map_or(&[][..], Vec::as_slice);
    report["dependency_map"] = map(base, before, proposed, changes)
        .unwrap_or_else(|reason| json!({"status":"LIMIT","reason":reason}));
}
