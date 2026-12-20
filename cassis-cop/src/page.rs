//! Pages as JSON, for hosts that build or draw them outside Rust.
//!
//! A page a portal sends is a list of elements, each an object with its
//! `id`, its `type` (a hypereffect component), its attributes and its
//! `children`:
//!
//! ```json
//! [{"id": "page", "type": "column", "children": [
//!   {"id": "title", "type": "text", "variant": "h1", "text": "Pay me"},
//!   {"id": "pay", "type": "button", "label": "Pay", "onPress": {"action": "pay"}}
//! ]}]
//! ```
//!
//! A page a client draws is the same shape, resolved: see
//! [`page_to_json`].

use crate::client::Page;
use hypereffect::vtree::Node;
use hypereffect::{Component, Value, json};
use std::collections::BTreeSet;

/// The elements of a page written as JSON (one object, or a list).
pub fn page_from_json(page: &Value) -> Result<Vec<Node>, String> {
    match page {
        Value::Array(roots) => roots.iter().map(node_from_json).collect(),
        Value::Object(_) => Ok(vec![node_from_json(page)?]),
        _ => Err("a page is an element or a list of elements".into()),
    }
}

fn node_from_json(element: &Value) -> Result<Node, String> {
    let element = element.as_object().ok_or("an element must be an object")?;
    let id = element
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or("an element has no id")?;
    let component: Component = element
        .get("type")
        .cloned()
        .ok_or_else(|| format!("{id}: no type"))
        .and_then(|ty| serde_json::from_value(ty).map_err(|e| format!("{id}: type: {e}")))?;
    let mut node = Node::new(id, component);
    for (name, value) in element {
        match name.as_str() {
            // Where an element goes comes from its place in the tree.
            "id" | "type" | "children" | "parent" | "before" => {}
            _ => node = node.set(name, value.clone()),
        }
    }
    if let Some(children) = element.get("children") {
        let children = children
            .as_array()
            .ok_or_else(|| format!("{id}: children must be a list"))?;
        for child in children {
            node = node.child(node_from_json(child)?);
        }
    }
    Ok(node)
}

/// A resolved page as JSON: `tree` (elements with `id`, `type`,
/// resolved `attrs` and `children`), `changed` (ids of the elements to
/// draw again, `""` for the list of top elements), `reset` (draw it
/// all anew), `removed`, `metadata`, and `signals`, what bound controls
/// show.
pub fn page_to_json(page: &Page) -> Value {
    let changes = &page.changes;
    let changed: BTreeSet<&String> = changes
        .created
        .iter()
        .chain(&changes.updated)
        .chain(&changes.reordered)
        .collect();
    json!({
        "tree": page.tree,
        "reset": changes.reset,
        "changed": changed,
        "removed": changes.removed,
        "metadata": page.metadata,
        "signals": page.signals,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_nodes_from_json() {
        let page = json!([{"id": "page", "type": "column", "children": [
            {"id": "title", "type": "text", "variant": "h1", "text": "Pay me"},
            {"id": "pay", "type": "button", "label": "Pay", "onPress": {"action": "pay"}}
        ]}]);
        let nodes = page_from_json(&page).unwrap();
        let lines: Vec<String> = hypereffect::vtree::render_into(None, &nodes)
            .iter()
            .map(|m| m.to_line())
            .collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[1].contains("\"parent\":\"page\""));
        assert!(page_from_json(&json!({"type": "text"})).is_err());
        assert!(page_from_json(&json!({"id": "x", "type": "nope"})).is_err());
    }
}
