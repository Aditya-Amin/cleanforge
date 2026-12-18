//! AI preferences: which model, whether setup finished, cached pricing.
//!
//! Nothing here is secret. The OpenRouter API key lives in the operating
//! system's credential store ([`crate::agent::credentials`]) and is never
//! written to this file, to the state file, to a trace or to a log.

use serde::{Deserialize, Serialize};

use crate::agent::usage::ModelPricing;

/// Model used when the user has expressed no preference.
pub const DEFAULT_MODEL_ID: &str = "meta/muse-ember-1.1:free";

/// One of the two models the user may choose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelChoice {
    /// OpenRouter model identifier sent on the wire.
    pub id: &'static str,
    /// Human label shown in the dashboard.
    pub label: &'static str,
    /// One-line description shown under the radio button.
    pub description: &'static str,
}

/// The complete model menu. Both entries were verified against
/// `GET https://openrouter.ai/api/v1/models`: both accept tool calls and both
/// are free, so a key with no credit balance can still investigate.
pub const MODEL_CHOICES: [ModelChoice; 2] = [
    ModelChoice {
        id: DEFAULT_MODEL_ID,
        label: "Muse Ember 1.1",
        description: "Balanced reasoning and speed. Recommended.",
    },
    ModelChoice {
        id: "nvidia/nemotron-3.5-super-vl:free",
        label: "Nemotron 3.5 Super VL",
        description: "Large context, strong visual detail.",
    },
];

/// Whether the first-run wizard has finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupState {
    /// The wizard has not been completed yet.
    #[default]
    NotStarted,
    /// The user connected, then chose to continue without AI.
    Skipped,
    /// A credential has been validated and saved.
    Connected,
}

/// Persisted AI preferences.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AiSettings {
    /// Selected OpenRouter model identifier.
    pub selected_model: String,
    /// First-run wizard outcome.
    pub setup: SetupState,
    /// Cached per-token pricing for the selected model (non-secret).
    pub pricing: Option<ModelPricing>,
    /// Whether the user asked for the wizard to be shown again.
    pub show_wizard: bool,
}

impl Default for AiSettings {
    fn default() -> Self {
        Self {
            selected_model: DEFAULT_MODEL_ID.to_owned(),
            setup: SetupState::NotStarted,
            pricing: None,
            show_wizard: true,
        }
    }
}

impl AiSettings {
    /// Label of the selected model, falling back to the identifier when the
    /// selection is no longer on the menu.
    #[must_use]
    pub fn model_label(&self) -> &str {
        MODEL_CHOICES
            .iter()
            .find(|choice| choice.id == self.selected_model)
            .map_or(self.selected_model.as_str(), |choice| choice.label)
    }

    /// Whether the selected model is still one of the offered choices.
    #[must_use]
    pub fn is_known_model(&self) -> bool {
        MODEL_CHOICES
            .iter()
            .any(|choice| choice.id == self.selected_model)
    }

    /// Select a model by identifier; unknown identifiers change nothing.
    ///
    /// Returns `true` when the selection changed.
    pub fn select_model(&mut self, id: &str) -> bool {
        if !self.is_known_model_id(id) {
            return false;
        }
        if self.selected_model == id {
            return false;
        }
        id.clone_into(&mut self.selected_model);
        self.pricing = None;
        true
    }

    /// Whether `id` is one of the offered choices.
    #[must_use]
    pub fn is_known_model_id(&self, id: &str) -> bool {
        Self::known_id(id)
    }

    /// Whether an identifier is on the menu.
    #[must_use]
    pub fn known_id(id: &str) -> bool {
        MODEL_CHOICES.iter().any(|choice| choice.id == id)
    }

    /// Whether the investigation can run: setup finished and a model chosen.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.setup == SetupState::Connected && self.is_known_model()
    }

    /// Replace the cached pricing for the selected model.
    pub fn cache_pricing(&mut self, pricing: ModelPricing) {
        self.pricing = Some(pricing);
    }

    /// Priced used for an estimate, when one is cached.
    #[must_use]
    pub fn pricing(&self) -> Option<ModelPricing> {
        self.pricing
    }
}

/// One recorded investigation, kept for the dashboard's history line.
///
/// Contains no transcript: only the task label, the outcome and the usage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
pub struct RunSummary {
    /// Run identifier.
    pub run: u64,
    /// Short label of the task.
    pub task: String,
    /// Model that served the run.
    pub model: String,
    /// Outcome label shown to the user.
    pub status: String,
    /// Model calls made.
    pub steps: u32,
    /// Input tokens consumed.
    pub tokens_in: u64,
    /// Output tokens produced.
    pub tokens_out: u64,
    /// Provider cost when reported, otherwise the estimate.
    pub cost_usd: Option<f64>,
    /// Whether the cost came from the provider or was estimated.
    pub cost_source: String,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Milliseconds since the Unix epoch.
    pub at_unix_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::{AiSettings, DEFAULT_MODEL_ID, MODEL_CHOICES, SetupState};
    use crate::agent::usage::ModelPricing;

    #[test]
    fn defaults_point_at_muse_ember_and_ask_for_the_wizard() {
        let settings = AiSettings::default();
        assert_eq!(settings.selected_model, DEFAULT_MODEL_ID);
        assert_eq!(settings.setup, SetupState::NotStarted);
        assert!(!settings.is_ready());
        assert!(settings.show_wizard);
        assert_eq!(settings.model_label(), "Muse Ember 1.1");
    }

    #[test]
    fn both_choices_are_real_and_known() {
        assert_eq!(MODEL_CHOICES.len(), 2);
        for choice in &MODEL_CHOICES {
            assert!(AiSettings::known_id(choice.id), "{}", choice.id);
            assert!(choice.id.ends_with(":free"), "{}", choice.id);
        }
        assert!(
            MODEL_CHOICES
                .iter()
                .any(|choice| choice.id.contains("nemotron"))
        );
    }

    #[test]
    fn an_unknown_model_is_never_selected() {
        let mut settings = AiSettings::default();
        assert!(!settings.select_model("gpt-4o"));
        assert_eq!(settings.selected_model, DEFAULT_MODEL_ID);

        assert!(settings.select_model(MODEL_CHOICES[1].id));
        assert_eq!(settings.model_label(), "Nemotron 3.5 Super VL");
        assert!(!settings.select_model(MODEL_CHOICES[1].id), "no-op change");
    }

    #[test]
    fn ready_requires_a_completed_setup() {
        let mut settings = AiSettings {
            setup: SetupState::Connected,
            ..AiSettings::default()
        };
        assert!(settings.is_ready());
        settings.setup = SetupState::Skipped;
        assert!(!settings.is_ready());
    }

    #[test]
    fn pricing_is_cached_per_model_and_cleared_on_switch() {
        let mut settings = AiSettings::default();
        settings.cache_pricing(ModelPricing {
            prompt_usd_per_token: 1e-6,
            completion_usd_per_token: 2e-6,
        });
        assert!(settings.pricing().is_some());
        settings.select_model(MODEL_CHOICES[1].id);
        assert!(
            settings.pricing().is_none(),
            "a new model needs new pricing"
        );
    }

    #[test]
    fn settings_round_trip_through_toml() {
        let settings = AiSettings {
            setup: SetupState::Connected,
            show_wizard: false,
            ..AiSettings::default()
        };
        let encoded = toml::to_string(&settings).expect("encode");
        let decoded: AiSettings = toml::from_str(&encoded).expect("decode");
        assert_eq!(decoded, settings);
        // No secret key can appear: this struct has nowhere to put one.
        assert!(!encoded.contains("sk-or"));
    }

    #[test]
    fn a_config_without_the_ai_section_still_loads() {
        let decoded: AiSettings = toml::from_str("").expect("defaults");
        assert_eq!(decoded, AiSettings::default());
    }
}
