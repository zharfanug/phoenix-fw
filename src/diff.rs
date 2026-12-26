//! Differences between two configurations, item by item.

use crate::model::Config;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, PartialEq, Serialize)]
pub struct Change {
    pub section: String,
    /// Name of the item, empty for a whole section.
    pub item: String,
    pub op: Op,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub before: Value,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub after: Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    Added,
    Removed,
    Changed,
    /// Same rules in another order, which can change what they do.
    Reordered,
}

pub fn diff(a: &Config, b: &Config) -> serde_json::Result<Vec<Change>> {
    let (a, b) = (serde_json::to_value(a)?, serde_json::to_value(b)?);
    let mut out = Vec::new();
    for (section, before) in a.as_object().into_iter().flatten() {
        let after = &b[section];
        let mut add = |item: String, op, before: &Value, after: &Value| {
            out.push(Change { section: section.clone(), item, op, before: before.clone(), after: after.clone() });
        };
        match (before.as_array(), after.as_array()) {
            (Some(x), Some(y)) if x.iter().chain(y).all(Value::is_object) => {
                let find = |list: &[Value], v: &Value| list.iter().find(|w| key(w) == key(v)).cloned();
                for v in x {
                    match find(y, v) {
                        None => add(name(v), Op::Removed, v, &Value::Null),
                        Some(w) if w != *v => add(name(&w), Op::Changed, v, &w),
                        Some(_) => {}
                    }
                }
                for w in y.iter().filter(|w| find(x, w).is_none()) {
                    add(name(w), Op::Added, &Value::Null, w);
                }
                let order = |list: &[Value], other: &[Value]| list.iter().filter(|v| find(other, v).is_some()).map(key).collect::<Vec<_>>();
                if (section == "policy" || section == "nat") && order(x, y) != order(y, x) {
                    add(String::new(), Op::Reordered, &Value::Null, &Value::Null);
                }
            }
            _ if before != after => add(String::new(), Op::Changed, before, after),
            _ => {}
        }
    }
    Ok(out)
}

/// What makes an item the same one after an edit.
fn key(v: &Value) -> String {
    match ["id", "name", "interface"].iter().find_map(|k| v[k].as_str()) {
        Some(s) => s.into(),
        None => format!("{} {}", v["destination"], v["metric"]),
    }
}

fn name(v: &Value) -> String {
    ["name", "interface", "destination"].iter().find_map(|k| v[k].as_str()).unwrap_or_default().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn shows_only_real_changes() {
        let rule = |id: &str, name: &str| {
            let any = ["any"];
            json!({"id": id, "name": name, "from": any, "to": any, "source": any, "destination": any, "services": any, "action": "allow"})
        };
        let config = |v: Value| serde_json::from_value::<Config>(v).unwrap();
        let a = config(json!({"hostname": "a", "zones": [{"id": "z", "name": "Z"}], "policy": [rule("r1", "One"), rule("r2", "Two")]}));
        let b = config(json!({"hostname": "b", "policy": [rule("r3", "New"), rule("r2", "Two"), rule("r1", "Renamed")]}));
        assert_eq!(diff(&a, &a).unwrap(), []);
        let got: Vec<_> = diff(&a, &b).unwrap().into_iter().map(|c| format!("{} {:?} {}", c.section, c.op, c.item)).collect();
        assert_eq!(got, ["hostname Changed ", "policy Changed Renamed", "policy Added New", "policy Reordered ", "zones Removed Z"]);
    }
}
