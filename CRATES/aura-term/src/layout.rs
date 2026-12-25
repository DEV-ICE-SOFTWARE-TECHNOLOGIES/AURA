//! Split-pane layouts and interactive AURA Rich-Blocks for structured CLI output.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitLayout {
    #[default]
    Single,
    Horizontal,
    Vertical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RichBlock {
    pub title: String,
    pub subtitle: String,
    pub badge: String,
    pub raw_json: String,
}

/// Detects JSON output emitted by `aura` CLI commands and promotes it to an interactive Carbon card.
pub fn try_parse_rich_block(title: &str, text: &str) -> Option<RichBlock> {
    let trimmed = text.trim();
    if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let keys = val.as_object()?.len();
    Some(RichBlock {
        title: title.to_string(),
        subtitle: format!("{keys} structured fields"),
        badge: "JSON BLOCK".into(),
        raw_json: trimmed.to_string(),
    })
}
