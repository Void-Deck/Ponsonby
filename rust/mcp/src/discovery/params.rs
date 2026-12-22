// SPDX-License-Identifier: AGPL-3.0-only

//! Validate only the fields defined by the discovery profile.
//! The JSON-RPC envelope is closed. Parameter and capability objects are
//! extensible, so clients may advertise features the reader does not use.

use serde_json::Value;

pub(super) fn valid_client(client: &Value) -> bool {
    client["name"].is_string()
        && client["version"].is_string()
        && ["title", "description", "websiteUrl"]
            .iter()
            .all(|name| client.get(name).is_none_or(Value::is_string))
        && client.get("icons").is_none_or(|icons| {
            icons
                .as_array()
                .is_some_and(|icons| icons.iter().all(valid_icon))
        })
}

fn valid_icon(icon: &Value) -> bool {
    icon["src"].is_string()
        && icon.get("mimeType").is_none_or(Value::is_string)
        && icon.get("sizes").is_none_or(|sizes| {
            sizes
                .as_array()
                .is_some_and(|sizes| sizes.iter().all(Value::is_string))
        })
        && icon
            .get("theme")
            .is_none_or(|theme| theme == "light" || theme == "dark")
}

// The frozen SDK accepts arrays as well as objects for opaque capability
// values. Named structures (roots, sampling, etc.) still require objects.
fn opaque(value: &Value) -> bool {
    value.is_object() || value.is_array()
}

fn capability_map(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|entries| entries.values().all(opaque))
}

pub(super) fn valid_capabilities(capabilities: &Value) -> bool {
    capabilities.is_object()
        && capabilities.get("experimental").is_none_or(capability_map)
        && capabilities.get("extensions").is_none_or(capability_map)
        && capabilities.get("roots").is_none_or(|roots| {
            roots.is_object() && roots.get("listChanged").is_none_or(Value::is_boolean)
        })
        && capabilities.get("sampling").is_none_or(|sampling| {
            sampling.is_object()
                && sampling.get("context").is_none_or(opaque)
                && sampling.get("tools").is_none_or(opaque)
        })
        && capabilities.get("elicitation").is_none_or(|elicitation| {
            elicitation.is_object()
                && elicitation.get("url").is_none_or(opaque)
                && elicitation.get("form").is_none_or(|form| {
                    form.is_object() && form.get("applyDefaults").is_none_or(Value::is_boolean)
                })
        })
        && capabilities.get("tasks").is_none_or(valid_tasks)
}

fn valid_tasks(tasks: &Value) -> bool {
    tasks.is_object()
        && tasks.get("list").is_none_or(opaque)
        && tasks.get("cancel").is_none_or(opaque)
        && tasks.get("requests").is_none_or(|requests| {
            requests.is_object()
                && requests.get("sampling").is_none_or(|sampling| {
                    sampling.is_object() && sampling.get("createMessage").is_none_or(opaque)
                })
                && requests.get("elicitation").is_none_or(|elicitation| {
                    elicitation.is_object() && elicitation.get("create").is_none_or(opaque)
                })
        })
}
