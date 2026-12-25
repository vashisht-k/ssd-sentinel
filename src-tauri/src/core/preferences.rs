use super::{lock, Core, ThermalThresholds};
use crate::model;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

impl Core {
    pub fn is_portable(&self) -> bool {
        self.portable.load(Ordering::SeqCst)
    }

    pub fn set_portable(&self, enabled: bool) {
        self.portable.store(enabled, Ordering::SeqCst);
    }

    pub fn is_en(&self) -> bool {
        lock(&self.language).as_str() == "en"
    }

    /// Picks the Turkish or English text for the active UI language.
    pub fn t<'a>(&self, tr: &'a str, en: &'a str) -> &'a str {
        crate::i18n::pick(self.is_en(), tr, en)
    }

    pub fn history(&self, id: &str) -> Result<Value, String> {
        lock(&self.store).history(id, &self.source_key)
    }

    pub fn events(&self, id: Option<&str>) -> Result<Value, String> {
        lock(&self.store).events(id, &self.source_key)
    }

    pub fn saved_jobs(&self, kind: &str, id: Option<&str>) -> Result<Value, String> {
        let mut jobs = lock(&self.store).jobs(kind, id)?;
        if kind == "recovery" {
            for job in jobs.as_array_mut().into_iter().flatten() {
                if let Some(items) = job.get_mut("recovery_items") {
                    crate::recovery::annotate_recovery_file_kinds(items);
                }
            }
        }
        Ok(jobs)
    }

    pub fn health_forecast(&self, id: &str) -> Result<Value, String> {
        let disk = self
            .disks()?
            .into_iter()
            .find(|d| d.id == id)
            .ok_or(self.t("Disk bulunamadı.", "Drive not found."))?;
        let history = self.history(id)?;
        let rows = history.as_array().map(Vec::as_slice).unwrap_or(&[]);
        Ok(model::compute_health_forecast(&disk, rows))
    }

    pub fn surface_checkpoint(&self, id: &str) -> Result<Option<Value>, String> {
        Ok(lock(&self.store)
            .get_surface_checkpoint(id)?
            .map(|v| crate::surface_heal::checkpoint_summary(&v)))
    }

    pub fn clear_surface_checkpoint(&self, id: &str) -> Result<(), String> {
        lock(&self.store).clear_surface_checkpoint(id)
    }

    pub fn set_minimise(&self, enabled: bool) -> Result<(), String> {
        self.set_preferences(enabled, None, None, None)
    }

    fn write_preferences(&self) -> Result<(), String> {
        let mode = if self.strict_health.load(Ordering::SeqCst) {
            "strict"
        } else {
            "default"
        };
        let minimise = self.minimise_to_tray.load(Ordering::SeqCst);
        let read_only_guard = self.read_only_guard.load(Ordering::SeqCst);
        let auto_check_updates = self.auto_check_updates.load(Ordering::SeqCst);
        let thermal_thresholds = self.thermal_thresholds();
        let lang = lock(&self.language).clone();
        std::fs::create_dir_all(&self.config.data_dir).map_err(|e| e.to_string())?;
        let temp = self.config.data_dir.join(format!(
            "preferences.{}.{}.tmp",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        if let Err(e) = std::fs::write(
            &temp,
            json!({
                "minimise_to_tray": minimise,
                "health_mode": mode,
                "read_only_guard": read_only_guard,
                "auto_check_updates": auto_check_updates,
                "thermal_thresholds": thermal_thresholds,
                "language": lang
            })
            .to_string(),
        ) {
            let _ = std::fs::remove_file(&temp);
            return Err(e.to_string());
        }
        if let Err(e) = std::fs::rename(&temp, self.config.data_dir.join("preferences.json")) {
            let _ = std::fs::remove_file(&temp);
            return Err(e.to_string());
        }
        Ok(())
    }

    pub fn set_preferences(
        &self,
        minimise: bool,
        health_mode: Option<&str>,
        language: Option<&str>,
        read_only_guard: Option<bool>,
    ) -> Result<(), String> {
        let mode = match health_mode {
            Some("strict") => "strict",
            Some("default") => "default",
            _ => {
                if self.strict_health.load(Ordering::SeqCst) {
                    "strict"
                } else {
                    "default"
                }
            }
        };
        if let Some(lang) = language {
            let normalized = if lang == "en" { "en" } else { "tr" };
            *lock(&self.language) = normalized.to_owned();
        }
        let new_strict = mode == "strict";
        let changed_strict = self.strict_health.swap(new_strict, Ordering::SeqCst) != new_strict;
        self.minimise_to_tray.store(minimise, Ordering::SeqCst);
        if let Some(ro) = read_only_guard {
            self.read_only_guard.store(ro, Ordering::SeqCst);
        }
        self.write_preferences()?;
        if changed_strict {
            self.refresh();
        }
        Ok(())
    }

    pub fn set_auto_check_updates(&self, enabled: bool) -> Result<(), String> {
        self.auto_check_updates.store(enabled, Ordering::SeqCst);
        self.write_preferences()
    }

    pub fn thermal_thresholds(&self) -> ThermalThresholds {
        lock(&self.thermal_thresholds).clone()
    }

    pub fn set_thermal_thresholds(
        &self,
        next: ThermalThresholds,
    ) -> Result<ThermalThresholds, String> {
        let clean = next.sanitized();
        *lock(&self.thermal_thresholds) = clean.clone();
        self.write_preferences()?;
        Ok(clean)
    }

    /// Read-only bottleneck analysis (works in both live and replay mode).
    pub fn analyze_write_bottlenecks(
        &self,
        disk_id: &str,
        letter: Option<&str>,
    ) -> Result<Value, String> {
        let disks = self.disks()?;
        let disk = disks
            .iter()
            .find(|d| d.id == disk_id)
            .ok_or(self.t("Disk bulunamadı.", "Drive not found."))?;
        let data = lock(&self.data);
        let windows = data["windows"].clone();
        let performance = data["performance"].clone();
        drop(data);
        let thresholds = self.thermal_thresholds();
        let analysis = crate::write_boost::analyze_write_bottlenecks(
            disk,
            &windows,
            &performance,
            letter,
            &thresholds,
        );
        serde_json::to_value(analysis).map_err(|e| e.to_string())
    }
}
