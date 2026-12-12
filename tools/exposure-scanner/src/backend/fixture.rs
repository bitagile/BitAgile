use std::collections::BTreeMap;
use std::path::Path;

use bitcoin::Script;
use serde::{Deserialize, Serialize};

use crate::backend::ChainBackend;
use crate::classify::ScriptHistory;
use crate::error::ScannerError;

/// Recorded JSON fixture entry for offline testing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureEntry {
    /// Optional simulated lookup error; when present, `lookup_script` returns `Err`.
    #[serde(default)]
    pub error: Option<String>,
    /// Recorded script history (ignored if `error` is `Some`).
    #[serde(default)]
    pub history: ScriptHistory,
}

/// Offline fixture backend keyed by lowercase hex `scriptPubKey`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FixtureBackend {
    pub scripts: BTreeMap<String, FixtureEntry>,
}

impl FixtureBackend {
    /// Creates an empty fixture backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads a fixture backend from a JSON file.
    pub fn from_file(path: &Path) -> Result<Self, ScannerError> {
        let data = std::fs::read_to_string(path)?;
        let parsed: Self = serde_json::from_str(&data)?;
        Ok(parsed)
    }

    /// Inserts a successful history fixture for a scriptPubKey.
    pub fn insert_history(&mut self, script_pubkey: &Script, history: ScriptHistory) {
        self.scripts.insert(
            hex::encode(script_pubkey.as_bytes()),
            FixtureEntry {
                error: None,
                history,
            },
        );
    }

    /// Inserts a simulated lookup failure for a scriptPubKey.
    pub fn insert_error(&mut self, script_pubkey: &Script, message: impl Into<String>) {
        self.scripts.insert(
            hex::encode(script_pubkey.as_bytes()),
            FixtureEntry {
                error: Some(message.into()),
                history: ScriptHistory::default(),
            },
        );
    }
}

impl ChainBackend for FixtureBackend {
    fn backend_name(&self) -> &'static str {
        "fixture"
    }

    fn lookup_script(&self, script_pubkey: &Script) -> Result<ScriptHistory, ScannerError> {
        let key = hex::encode(script_pubkey.as_bytes());
        match self.scripts.get(&key) {
            Some(entry) => {
                if let Some(err) = &entry.error {
                    Err(ScannerError::Backend(err.clone()))
                } else {
                    Ok(entry.history.clone())
                }
            }
            None => Ok(ScriptHistory::default()),
        }
    }
}
