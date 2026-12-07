use std::fmt;

use serde::Serialize;

use crate::model::Item;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Changed,
    Lost,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Info => "info",
            Severity::Changed => "changed",
            Severity::Lost => "LOST",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ItemRef {
    pub id: String,
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<ItemRef>,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub items_read: usize,
    pub items_written: usize,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn item(&mut self, severity: Severity, item: &Item, message: impl Into<String>) {
        self.findings.push(Finding {
            severity,
            item: Some(ItemRef {
                id: item.id.clone(),
                title: item.label(),
            }),
            message: message.into(),
        });
    }

    pub fn global(&mut self, severity: Severity, message: impl Into<String>) {
        self.findings.push(Finding {
            severity,
            item: None,
            message: message.into(),
        });
    }

    pub fn lost(&mut self, item: &Item, message: impl Into<String>) {
        self.item(Severity::Lost, item, message);
    }

    pub fn changed(&mut self, item: &Item, message: impl Into<String>) {
        self.item(Severity::Changed, item, message);
    }

    pub fn info(&mut self, item: &Item, message: impl Into<String>) {
        self.item(Severity::Info, item, message);
    }

    pub fn count(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .count()
    }

    pub fn is_lossless(&self) -> bool {
        self.count(Severity::Lost) == 0
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{} item(s) read, {} written; {} lost, {} changed, {} info",
            self.items_read,
            self.items_written,
            self.count(Severity::Lost),
            self.count(Severity::Changed),
            self.count(Severity::Info),
        )?;
        let mut sorted: Vec<&Finding> = self.findings.iter().collect();
        sorted.sort_by_key(|f| std::cmp::Reverse(f.severity));
        for finding in sorted {
            match &finding.item {
                Some(item) => writeln!(
                    f,
                    "  [{}] {}: {}",
                    finding.severity, item.title, finding.message
                )?,
                None => writeln!(f, "  [{}] {}", finding.severity, finding.message)?,
            }
        }
        Ok(())
    }
}
