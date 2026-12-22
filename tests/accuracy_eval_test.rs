use std::collections::{BTreeMap, HashSet};
use std::fs;

use serde::Deserialize;
use streaming_pii_proxy::config::RuleConfig;
use streaming_pii_proxy::detector::{DetectionPipeline, RuleKind};

#[derive(Debug, Deserialize)]
struct ExpectedEntity {
    kind: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct EvalRecord {
    text: String,
    expected: Vec<ExpectedEntity>,
}

#[derive(Debug, Default, Clone, Copy)]
struct Counts {
    tp: usize,
    fp: usize,
    fn_: usize,
}

impl Counts {
    fn precision(self) -> f64 {
        if self.tp + self.fp == 0 {
            1.0
        } else {
            self.tp as f64 / (self.tp + self.fp) as f64
        }
    }

    fn recall(self) -> f64 {
        if self.tp + self.fn_ == 0 {
            1.0
        } else {
            self.tp as f64 / (self.tp + self.fn_) as f64
        }
    }

    fn f1(self) -> f64 {
        let p = self.precision();
        let r = self.recall();
        if p + r == 0.0 {
            0.0
        } else {
            2.0 * p * r / (p + r)
        }
    }
}

fn evaluate(records: &[EvalRecord], use_validators: bool) -> (BTreeMap<String, Counts>, Counts) {
    let pipe = DetectionPipeline::new(RuleConfig {
        use_validators,
        ..RuleConfig::default()
    })
    .unwrap();

    let mut by_rule: BTreeMap<String, Counts> = BTreeMap::new();
    for k in RuleKind::ALL {
        by_rule.insert(k.as_str().to_string(), Counts::default());
    }

    let mut total = Counts::default();

    for rec in records {
        let expected_set: HashSet<(String, String)> = rec
            .expected
            .iter()
            .map(|e| (e.kind.clone(), e.value.clone()))
            .collect();

        let matches = pipe.scan(&rec.text);
        let predicted_set: HashSet<(String, String)> = matches
            .into_iter()
            .map(|m| (m.kind.as_str().to_string(), rec.text[m.start..m.end].to_string()))
            .collect();

        for item in &predicted_set {
            let entry = by_rule.entry(item.0.clone()).or_default();
            if expected_set.contains(item) {
                entry.tp += 1;
                total.tp += 1;
            } else {
                entry.fp += 1;
                total.fp += 1;
            }
        }

        for item in &expected_set {
            if !predicted_set.contains(item) {
                by_rule.entry(item.0.clone()).or_default().fn_ += 1;
                total.fn_ += 1;
            }
        }
    }

    (by_rule, total)
}

fn print_table(label: &str, by_rule: &BTreeMap<String, Counts>, total: Counts) {
    println!("\n=== {label} ===");
    println!(
        "{:<10} {:>4} {:>4} {:>4} {:>10} {:>10} {:>10}",
        "Rule", "TP", "FP", "FN", "Precision", "Recall", "F1"
    );
    for (rule, c) in by_rule {
        println!(
            "{:<10} {:>4} {:>4} {:>4} {:>10.4} {:>10.4} {:>10.4}",
            rule,
            c.tp,
            c.fp,
            c.fn_,
            c.precision(),
            c.recall(),
            c.f1()
        );
    }
    println!(
        "{:<10} {:>4} {:>4} {:>4} {:>10.4} {:>10.4} {:>10.4}",
        "OVERALL",
        total.tp,
        total.fp,
        total.fn_,
        total.precision(),
        total.recall(),
        total.f1()
    );
}

#[test]
fn accuracy_ablation_raw_vs_validated() {
    let raw_jsonl = fs::read_to_string("data/eval_corpus.jsonl").unwrap();
    let records: Vec<EvalRecord> = raw_jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    assert!(records.len() >= 180, "expected >= 180 corpus records, got {}", records.len());

    let (raw_rules, raw_total) = evaluate(&records, false);
    let (val_rules, val_total) = evaluate(&records, true);

    print_table("Raw Rules Only (use_validators = false)", &raw_rules, raw_total);
    print_table("Full Pipeline (use_validators = true)", &val_rules, val_total);

    println!(
        "\nFalse positive reduction: {} -> {} ({:.1}% fewer FPs)",
        raw_total.fp,
        val_total.fp,
        if raw_total.fp > 0 {
            (raw_total.fp - val_total.fp) as f64 * 100.0 / raw_total.fp as f64
        } else {
            0.0
        }
    );

    assert!(
        val_total.fp < raw_total.fp,
        "expected validators to cut false positives (raw={} val={})",
        raw_total.fp,
        val_total.fp
    );
    assert!(
        val_total.f1() > raw_total.f1(),
        "expected validators to improve F1 (raw={} val={})",
        raw_total.f1(),
        val_total.f1()
    );
    assert!(
        val_total.recall() >= 0.95,
        "expected high recall on synthetic corpus, got {}",
        val_total.recall()
    );
}
