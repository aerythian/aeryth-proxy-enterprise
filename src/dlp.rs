/// A best-effort, heuristic DLP scanner for GDPR Article-9 special-category
/// signals. Intentionally CONSERVATIVE (flag-and-drop on suspicion): the aim
/// is to avoid ever persisting special-category prompt text, not to classify
/// perfectly. High-precision classification is a control-plane (RAG) concern;
/// here we only need a cheap gate that keeps sensitive content out of storage.
pub struct DlpScanner {
    categories: Vec<(&'static str, Vec<&'static str>)>,
}

#[derive(Debug)]
pub struct DlpVerdict {
    pub sensitive: bool,
    pub categories: Vec<&'static str>,
}

impl DlpScanner {
    #[must_use]
    pub fn new() -> Self {
        // Small English + French keyword sets per Article-9 category. Crude by
        // design; documented as heuristic. Substring match on lowercased text.
        let categories = vec![
            (
                "health",
                vec![
                    "diagnos",
                    "cancer",
                    "depression",
                    "dépression",
                    "pregnan",
                    "enceinte",
                    "hospital",
                    "medication",
                    "médicament",
                    "maladie",
                    "santé mentale",
                ],
            ),
            (
                "sexual_orientation",
                vec![
                    "homosexual",
                    "gay ",
                    "lesbian",
                    "transgender",
                    "orientation sexuelle",
                    "bisexual",
                ],
            ),
            (
                "religion",
                vec![
                    "muslim",
                    "christian",
                    "jewish",
                    "religiou",
                    "religieu",
                    "église",
                    "mosqu",
                    "synagog",
                    "islam",
                    "catholic",
                ],
            ),
            (
                "political",
                vec![
                    "political party",
                    "parti politique",
                    "vote for",
                    "left-wing",
                    "right-wing",
                    "extrême droite",
                    "extrême gauche",
                ],
            ),
            (
                "racial_ethnic",
                vec!["ethnic origin", "origine ethnique", "racial origin"],
            ),
            (
                "trade_union",
                vec!["trade union", "syndicat", "union membership"],
            ),
            (
                "genetic_biometric",
                vec![
                    "genetic data",
                    "données génétiques",
                    "biometric",
                    "biométrique",
                ],
            ),
        ];
        Self { categories }
    }

    #[must_use]
    pub fn scan(&self, text: &str) -> DlpVerdict {
        let lower = text.to_lowercase();
        let hits: Vec<&'static str> = self
            .categories
            .iter()
            .filter(|(_, kws)| kws.iter().any(|k| lower.contains(k)))
            .map(|(name, _)| *name)
            .collect();
        DlpVerdict {
            sensitive: !hits.is_empty(),
            categories: hits,
        }
    }
}

impl Default for DlpScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn flags_article9_categories_and_passes_neutral() {
        let d = DlpScanner::new();
        assert!(
            d.scan("patient diagnosed with cancer, needs medication")
                .sensitive
        );
        assert!(d.scan("ma pratique religieuse à la mosquée").sensitive);
        assert!(
            !d.scan("please summarize this quarterly sales report")
                .sensitive
        );
        // case-insensitive
        assert!(d.scan("DIAGNOSIS: DEPRESSION").sensitive);
    }
}
