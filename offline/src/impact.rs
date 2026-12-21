// Multi-source reachability, traversed once per snapshot. Keep one deterministic
// example path for each virtual, including those detached by the new state.
use super::*;
use checks::Graph;
type Paths = Map<String, Option<String>>;
fn reach(db: &Db, edges: &Graph, changes: &Set<String>) -> Paths {
    let roots: Set<_> = changes.iter().filter(|k| db.contains_key(*k)).collect();
    let mut downstream = Set::new();
    for root in &roots {
        if let Some(next) = edges.get(*root) {
            downstream.extend(next.iter().filter(|k| roots.contains(k)))
        }
    }
    let mut reached = Paths::new();
    // Prefer a dependency as origin over an edited consumer. A second pass
    // includes cycles with no independent root.
    for fallback in [false, true] {
        let mut queue = VecDeque::new();
        for &key in &roots {
            if (fallback || !downstream.contains(key)) && !reached.contains_key(key) {
                reached.insert(key.clone(), None);
                queue.push_back(key.clone())
            }
        }
        while let Some(key) = queue.pop_front() {
            if let Some(next) = edges.get(&key) {
                for child in next {
                    if db.contains_key(child) && !reached.contains_key(child) {
                        reached.insert(child.clone(), Some(key.clone()));
                        queue.push_back(child.clone())
                    }
                }
            }
        }
    }
    reached
}
fn snapshot(db: &Db, paths: &Paths, key: &str) -> Value {
    let Some(obj) = db.get(key) else {
        return Value::Null;
    };
    let mut path = vec![];
    let mut cursor = Some(key).filter(|k| paths.contains_key(*k));
    while let Some(k) = cursor {
        if path.len() >= 32 {
            break;
        }
        path.push(k);
        cursor = paths.get(k).and_then(|v| v.as_deref());
    }
    path.reverse();
    json!({"destination":routing_value(Some(obj),"destination"),"pool":routing_value(Some(obj),"pool"),"path":path,"path_truncated":cursor.is_some()})
}
pub(super) fn calculate(base: &Db, state: &Db, edges: &Graph, changes: &[Value]) -> Value {
    let roots = changes
        .iter()
        .filter(|c| c["action"] != "unchanged")
        .filter_map(|c| c["object"].as_str().map(String::from))
        .collect::<Set<_>>();
    if roots.is_empty() {
        return json!({"count":0,"direct":0,"indirect":0,"servers":[],"truncated":false});
    }
    let empty = Set::new();
    let before = {
        let mut r = checks::check(base, &empty, &empty, false, None);
        extended::check(&mut r, base, base, &empty, &empty, false, None, 0);
        reach(base, &r.edges, &roots)
    };
    let after = reach(state, edges, &roots);
    let servers: Set<_> = before
        .keys()
        .chain(after.keys())
        .filter(|k| k.starts_with("ltm virtual /"))
        .collect();
    let direct = servers.iter().filter(|k| roots.contains(**k)).count();
    let items=servers.iter().take(2000).map(|&k|{
        let action=if !state.contains_key(k){"delete"}else if !base.contains_key(k){"create"}
            else if roots.contains(k){"update"}else{"dependent"};
        json!({"object":k,"action":action,"before":snapshot(base,&before,k),"after":snapshot(state,&after,k)})
    }).collect::<Vec<_>>();
    json!({"count":servers.len(),"direct":direct,"indirect":servers.len()-direct,"truncated":items.len()<servers.len(),"servers":items})
}
