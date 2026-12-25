use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Health {
    pub percent: Option<u32>,
    pub status: String,
    pub method: Option<String>,
    pub explanation: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SmartRow {
    pub id: String,
    pub name: String,
    pub original: String,
    pub raw: String,
    pub value: Option<f64>,
    pub worst: Option<f64>,
    pub threshold: Option<f64>,
    pub description: String,
    pub level: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Alert {
    pub code: String,
    pub level: String,
    pub title: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Disk {
    pub id: String,
    pub stable_identity: bool,
    pub device: String,
    pub device_type: String,
    pub model: String,
    pub serial: Option<String>,
    pub firmware: Option<String>,
    #[serde(rename = "type")]
    pub kind: String,
    pub protocol: Option<String>,
    pub metrics: Value,
    pub health: Health,
    pub smart: Vec<SmartRow>,
    pub alerts: Vec<Alert>,
    pub capabilities: Value,
    pub interface: Option<String>,
    pub logical_block_size: Option<u64>,
    pub physical_block_size: Option<u64>,
    pub rotation_rate: Option<u64>,
    pub nvme_eui64: Vec<String>,
    #[serde(default)]
    pub nvme_nguid: Vec<String>,
    #[serde(default)]
    pub wwn: Option<String>,
    pub source_time: Option<i64>,
    pub os_disk_number: Option<u64>,
    pub os_serial: Option<String>,
    pub os_model: Option<String>,
    pub volumes: Vec<Value>,
    #[serde(default)]
    pub bus_link: Value,
    #[serde(default)]
    pub optimization: Value,
    #[serde(default)]
    pub read_incomplete: bool,
    #[serde(default)]
    pub read_warning: Option<String>,
}

pub fn unsigned(value: &Value) -> Option<String> {
    if !value.is_number() {
        return None;
    }
    let text = value.to_string();
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())).then_some(text)
}

pub(super) fn metric(value: &Value) -> Value {
    if value.as_f64().is_some_and(|n| n.is_finite() && n >= 0.0) {
        value.clone()
    } else {
        Value::Null
    }
}

pub(super) fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

pub(super) fn format_nvme_interface(raw: String) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return raw;
    }
    if trimmed.to_ascii_lowercase().starts_with("nvme") {
        trimmed.to_owned()
    } else if trimmed.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        format!("NVMe {trimmed}")
    } else {
        trimmed.to_owned()
    }
}
