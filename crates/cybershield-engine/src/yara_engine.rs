use anyhow::{anyhow, Context, Result};
use cybershield_common::models::Severity;
use std::path::Path;
use std::sync::{Arc, RwLock};
use yara_x::{Compiler, MetaValue, Rules, Scanner};

#[derive(Debug, Clone)]
pub struct YaraMatch {
    pub rule_name: String,
    pub threat_name: String,
    pub severity: Severity,
    pub description: String,
}

struct CompiledRuleset {
    rules: Rules,
    rule_count: usize,
}

pub struct YaraEngine {
    inner: RwLock<Option<Arc<CompiledRuleset>>>,
}

impl Default for YaraEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl YaraEngine {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(None),
        }
    }

    /// Compiles all `.yar` and `.yara` files in `yara_dir` and returns the count of compiled rules.
    pub fn load_from_dir(yara_dir: &Path) -> Result<Self> {
        let engine = Self::new();
        engine.reload_from_dir(yara_dir)?;
        Ok(engine)
    }

    /// Compiles into a fresh `Rules` instance and atomically swaps it under a write lock.
    pub fn reload_from_dir(&self, yara_dir: &Path) -> Result<usize> {
        let compiled = compile_directory(yara_dir)?;
        let count = compiled.rule_count;
        let arc = Arc::new(compiled);
        let mut guard = self
            .inner
            .write()
            .map_err(|_| anyhow!("Verrou YARA-X corrompu"))?;
        *guard = Some(arc);
        Ok(count)
    }

    /// Compiles rules from in-memory source string (useful for unit tests and validation).
    pub fn reload_from_source(&self, source: &str) -> Result<usize> {
        let mut compiler = Compiler::new();
        compiler
            .add_source(source)
            .map_err(|e| anyhow!("Erreur de compilation YARA-X : {}", e))?;
        let rules = compiler.build();
        let rule_count = rules.iter().count();
        let arc = Arc::new(CompiledRuleset { rules, rule_count });
        let mut guard = self
            .inner
            .write()
            .map_err(|_| anyhow!("Verrou YARA-X corrompu"))?;
        *guard = Some(arc);
        Ok(rule_count)
    }

    /// Validates that a directory of `.yar` files compiles cleanly without modifying active rules.
    pub fn validate_directory(yara_dir: &Path) -> Result<usize> {
        let compiled = compile_directory(yara_dir)?;
        Ok(compiled.rule_count)
    }

    pub fn rule_count(&self) -> usize {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|r| r.rule_count))
            .unwrap_or(0)
    }

    pub fn scan_bytes(&self, data: &[u8]) -> Vec<YaraMatch> {
        let snapshot = match self.inner.read() {
            Ok(g) => g.clone(),
            Err(_) => return Vec::new(),
        };
        let Some(ruleset) = snapshot else {
            return Vec::new();
        };

        let mut scanner = Scanner::new(&ruleset.rules);
        scanner.set_timeout(std::time::Duration::from_secs(5));

        let Ok(results) = scanner.scan(data) else {
            return Vec::new();
        };

        let mut matches = Vec::new();
        for rule in results.matching_rules() {
            let rule_name = rule.identifier().to_string();
            let mut threat_name = format!("YARA.{}", rule_name);
            let mut severity = Severity::High;
            let mut description = format!("Règle YARA-X déclenchée : {}", rule_name);

            for (key, value) in rule.metadata() {
                if let MetaValue::String(val) = value {
                    match key {
                        "threat_name" => threat_name = val.to_string(),
                        "description" => description = val.to_string(),
                        "severity" => {
                            severity = match val.to_ascii_lowercase().as_str() {
                                "low" | "faible" => Severity::Low,
                                "medium" | "moyenne" => Severity::Medium,
                                "critical" | "critique" => Severity::Critical,
                                _ => Severity::High,
                            };
                        }
                        _ => {}
                    }
                }
            }

            matches.push(YaraMatch {
                rule_name,
                threat_name,
                severity,
                description,
            });
        }
        matches
    }
}

fn compile_directory(yara_dir: &Path) -> Result<CompiledRuleset> {
    let mut compiler = Compiler::new();
    let mut files_found = 0usize;

    if yara_dir.exists() {
        let mut paths: Vec<_> = walkdir::WalkDir::new(yara_dir)
            .max_depth(3)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .filter(|e| {
                matches!(
                    e.path()
                        .extension()
                        .and_then(|s| s.to_str())
                        .map(|s| s.to_ascii_lowercase())
                        .as_deref(),
                    Some("yar") | Some("yara")
                )
            })
            .map(|e| e.into_path())
            .collect();
        paths.sort();

        for path in paths {
            let src = std::fs::read_to_string(&path)
                .with_context(|| format!("Lecture de la règle YARA {}", path.display()))?;
            compiler
                .add_source(src.as_str())
                .map_err(|e| anyhow!("Erreur YARA-X dans {} : {}", path.display(), e))?;
            files_found += 1;
        }
    }

    let rules = compiler.build();
    let rule_count = rules.iter().count();
    tracing::info!(
        "YARA-X compilé : {} règle(s) depuis {} fichier(s)",
        rule_count,
        files_found
    );
    Ok(CompiledRuleset { rules, rule_count })
}
