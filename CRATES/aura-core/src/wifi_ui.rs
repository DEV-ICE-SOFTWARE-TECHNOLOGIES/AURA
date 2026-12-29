//! Compact OS-free IBM Carbon v11 state model for the Recovery Wi-Fi Picker.
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.

#![forbid(unsafe_code)]

use crate::i18n::Language;

/// High-level state of recovery network connectivity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WifiUiStatus {
    #[default]
    Idle,
    Scanning,
    Connecting,
    Connected,
    UsbTethering,
    Offline,
    Error,
}

impl WifiUiStatus {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Idle => "IDLE",
            Self::Scanning => "SCANNING",
            Self::Connecting => "CONNECTING",
            Self::Connected => "CONNECTED",
            Self::UsbTethering => "USB TETHER",
            Self::Offline => "OFFLINE",
            Self::Error => "ERROR",
        }
    }
}

/// Compact security classification for the Wi-Fi picker list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WifiSecurityUi {
    Open,
    Wpa2,
    Wpa3,
    #[default]
    Wpa2Wpa3,
}

impl WifiSecurityUi {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::Wpa2 => "WPA2",
            Self::Wpa3 => "WPA3",
            Self::Wpa2Wpa3 => "WPA2/3",
        }
    }
}

/// One visible network row in the recovery Wi-Fi picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiNetworkUi {
    pub ssid: String,
    pub signal_dbm: i32,
    pub security: WifiSecurityUi,
}

/// Interactive state for the Kiosk Pre-Flight Recovery Wi-Fi card.
/// `enabled` defaults to `false` so standard booted screens & golden hashes are unaffected.
#[derive(Debug, Clone, Default)]
pub struct RecoveryWifiUiState {
    pub enabled: bool,
    pub status: WifiUiStatus,
    pub active_ssid: Option<String>,
    pub ipv4: Option<String>,
    pub usb_tether_iface: Option<String>,
    pub networks: Vec<WifiNetworkUi>,
    pub selected_idx: Option<usize>,
    pub password_input: String,
    pub password_visible: bool,
    pub password_focused: bool,
    pub status_note: Option<String>,
    pub offline_selected: bool,
}

impl RecoveryWifiUiState {
    pub fn select_network(&mut self, idx: usize) {
        if idx < self.networks.len() {
            if self.selected_idx != Some(idx) {
                self.password_input.clear();
                self.password_visible = false;
            }
            self.selected_idx = Some(idx);
            self.offline_selected = false;
        }
    }

    pub fn selected_network(&self) -> Option<&WifiNetworkUi> {
        self.selected_idx.and_then(|i| self.networks.get(i))
    }

    pub fn push_password_char(&mut self, ch: char) {
        if self.password_input.len() < 64 && !ch.is_control() {
            self.password_input.push(ch);
        }
    }

    pub fn pop_password_char(&mut self) {
        self.password_input.pop();
    }

    /// Wipes the password input buffer and resets focus/reveal state.
    pub fn clear_secret(&mut self) {
        self.password_input.clear();
        self.password_visible = false;
        self.password_focused = false;
    }

    pub fn is_network_ready(&self) -> bool {
        matches!(
            self.status,
            WifiUiStatus::Connected | WifiUiStatus::UsbTethering
        )
    }

    pub fn can_proceed(&self) -> bool {
        self.is_network_ready() || self.offline_selected
    }

    pub fn status_line(&self, lang: Language) -> String {
        match self.status {
            WifiUiStatus::Connected => {
                let ssid = self.active_ssid.as_deref().unwrap_or("WLAN");
                let ip = self.ipv4.as_deref().unwrap_or("-");
                format!("{ssid} · {ip}")
            }
            WifiUiStatus::UsbTethering => {
                let iface = self.usb_tether_iface.as_deref().unwrap_or("usb0");
                if lang == Language::De {
                    format!("USB-Reverse-Tethering aktiv ({iface})")
                } else {
                    format!("USB reverse tethering active ({iface})")
                }
            }
            WifiUiStatus::Offline => {
                if lang == Language::De {
                    "Offline-Modus gewählt".into()
                } else {
                    "Offline mode selected".into()
                }
            }
            WifiUiStatus::Scanning => {
                if lang == Language::De {
                    "Suche nach WLAN-Netzen...".into()
                } else {
                    "Scanning Wi-Fi networks...".into()
                }
            }
            WifiUiStatus::Connecting => {
                if lang == Language::De {
                    "Verbinde...".into()
                } else {
                    "Connecting...".into()
                }
            }
            WifiUiStatus::Error => self.status_note.clone().unwrap_or_else(|| "Error".into()),
            WifiUiStatus::Idle => {
                if let Some(ref iface) = self.usb_tether_iface {
                    if lang == Language::De {
                        format!("USB-Tethering erkannt ({iface})")
                    } else {
                        format!("USB tether detected ({iface})")
                    }
                } else if lang == Language::De {
                    "Nicht verbunden · WLAN optional".into()
                } else {
                    "Disconnected · Wi-Fi optional".into()
                }
            }
        }
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub fn preview_sample() -> Self {
        Self {
            enabled: true,
            status: WifiUiStatus::Idle,
            networks: vec![
                WifiNetworkUi {
                    ssid: "AuraLab-5G".into(),
                    signal_dbm: -48,
                    security: WifiSecurityUi::Wpa3,
                },
                WifiNetworkUi {
                    ssid: "HomeNet".into(),
                    signal_dbm: -61,
                    security: WifiSecurityUi::Wpa2,
                },
                WifiNetworkUi {
                    ssid: "GuestOpen".into(),
                    signal_dbm: -74,
                    security: WifiSecurityUi::Open,
                },
            ],
            selected_idx: Some(0),
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wifi_ui_selection_secret_clear_and_offline_flow() {
        let mut st = RecoveryWifiUiState::preview_sample();
        assert!(!st.is_network_ready());
        assert!(!st.can_proceed());

        st.push_password_char('A');
        st.push_password_char('1');
        assert_eq!(st.password_input, "A1");
        st.pop_password_char();
        assert_eq!(st.password_input, "A");

        // Switching SSID clears previous password buffer
        st.select_network(1);
        assert!(st.password_input.is_empty());

        st.offline_selected = true;
        st.status = WifiUiStatus::Offline;
        assert!(st.can_proceed());

        st.push_password_char('Z');
        st.password_visible = true;
        st.password_focused = true;
        st.clear_secret();
        assert!(st.password_input.is_empty());
        assert!(!st.password_visible);
        assert!(!st.password_focused);
    }
}
