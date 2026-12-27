//! OS-free IBM Carbon v11 interactive tile state (`Touch to expand` & drill-down helpers).
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.
//! Animates tile expansion height smoothly at 120 Hz, honoring `NavAnimationMode::Instant`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Tracks expand/collapse targets and smoothly interpolated `0.0..=1.0` heights per tile ID.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TileExpandState {
    expanded: BTreeMap<String, bool>,
    progress: BTreeMap<String, f32>,
}

impl TileExpandState {
    pub fn toggle(&mut self, id: &str, instant: bool) -> bool {
        let prev = self.progress(id);
        let next = !self.is_expanded(id);
        self.expanded.insert(id.to_string(), next);
        if instant {
            self.progress
                .insert(id.to_string(), if next { 1.0 } else { 0.0 });
        } else {
            self.progress.insert(id.to_string(), prev);
        }
        next
    }

    pub fn is_expanded(&self, id: &str) -> bool {
        self.expanded.get(id).copied().unwrap_or(false)
    }

    pub fn progress(&self, id: &str) -> f32 {
        self.progress
            .get(id)
            .copied()
            .unwrap_or_else(|| if self.is_expanded(id) { 1.0 } else { 0.0 })
            .clamp(0.0, 1.0)
    }

    pub fn is_animating(&self) -> bool {
        self.expanded.iter().any(|(k, &en)| {
            let target = if en { 1.0 } else { 0.0 };
            let cur = self.progress.get(k).copied().unwrap_or(target);
            (target - cur).abs() > 0.005
        })
    }

    /// Advances all tile height interpolations by `dt_sec`. Returns `true` if any tile moved.
    pub fn tick(&mut self, dt_sec: f32, instant: bool) -> bool {
        let mut changed = false;
        let rate = 1.0 - (-18.0 * dt_sec.clamp(0.001, 0.08)).exp();
        for (k, &en) in &self.expanded {
            let target = if en { 1.0 } else { 0.0 };
            let cur = self.progress.entry(k.clone()).or_insert(target);
            let diff = target - *cur;
            if instant || diff.abs() < 0.005 {
                if (*cur - target).abs() > f32::EPSILON {
                    *cur = target;
                    changed = true;
                }
            } else {
                *cur = (*cur + diff * rate).clamp(0.0, 1.0);
                changed = true;
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expandable_tile_animates_smoothly_and_respects_instant() {
        let mut st = TileExpandState::default();
        assert!(!st.is_expanded("ov_device"));
        assert_eq!(st.progress("ov_device"), 0.0);

        assert!(st.toggle("ov_device", false));
        assert!(st.is_animating());
        assert!(st.tick(0.016, false));
        let mid = st.progress("ov_device");
        assert!(mid > 0.0 && mid < 1.0);

        for _ in 0..40 {
            st.tick(0.016, false);
        }
        assert!(!st.is_animating());
        assert_eq!(st.progress("ov_device"), 1.0);

        assert!(!st.toggle("ov_device", true));
        assert_eq!(st.progress("ov_device"), 0.0);
        assert!(!st.is_animating());
    }
}
