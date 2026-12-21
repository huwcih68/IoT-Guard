//! Offline inference for the numeric IoT-23 forest. This module never loads Python objects.
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Path};

const FEATURES: [&str; 10] = [
    "connections",
    "orig_ip_bytes",
    "resp_ip_bytes",
    "orig_packets",
    "resp_packets",
    "failed_connections",
    "tcp_connections",
    "udp_connections",
    "icmp_connections",
    "duration_seconds",
];
const MAX_DEPTH: usize = 12;
const MAX_VECTORS: usize = 4096;
type Input = [f64; FEATURES.len()];

#[derive(Deserialize, Debug, Clone, Copy)]
struct Node(i32, i32, i32, f64, f64);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    format: String,
    features: Vec<String>,
    threshold: f64,
    trees: Vec<Vec<Node>>,
    vectors: Vec<(Input, f64)>,
}

#[derive(Deserialize)]
struct Registry {
    models: Vec<Metadata>,
}
#[derive(Deserialize)]
struct Metadata {
    id: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    dtype: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    units: Vec<String>,
    native_sha256: Option<String>,
    features: Vec<String>,
    threshold: f64,
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    ensure!(file.metadata()?.is_file(), "Expected regular file");
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "Model file too large");
    Ok(bytes)
}

fn check_tree(tree: &[Node]) -> Result<()> {
    ensure!(
        !tree.is_empty() && tree.len() < (1 << (MAX_DEPTH + 1)),
        "Invalid tree size"
    );
    let mut seen = vec![false; tree.len()];
    let mut stack = vec![(0usize, 0usize)];
    while let Some((i, depth)) = stack.pop() {
        ensure!(
            depth <= MAX_DEPTH && i < tree.len() && !seen[i],
            "Invalid tree edge"
        );
        seen[i] = true;
        let Node(field, left, right, split, p) = tree[i];
        if field == -1 {
            ensure!(
                left == -1 && right == -1 && (0.0..=1.0).contains(&p),
                "Invalid probability leaf"
            );
        } else {
            ensure!(
                (0..FEATURES.len() as i32).contains(&field) && split.is_finite(),
                "Invalid split"
            );
            for child in [left, right] {
                ensure!(child > i as i32, "Non-forward decision edge");
                stack.push((child as usize, depth + 1));
            }
        }
    }
    ensure!(seen.into_iter().all(|used| used), "Unreachable node");
    Ok(())
}

struct Forest(Vec<Vec<Node>>);
impl Forest {
    fn checked(trees: Vec<Vec<Node>>) -> Result<Self> {
        ensure!((1..=128).contains(&trees.len()), "Invalid tree count");
        for tree in &trees {
            check_tree(tree)?;
        }
        Ok(Self(trees))
    }

    fn predict(&self, input: &Input) -> Result<f64> {
        ensure!(
            input.iter().all(|&x| x >= 0.0 && (x as f32).is_finite()),
            "Invalid feature value"
        );
        let mut sum = 0.0;
        for tree in &self.0 {
            let mut i = 0usize;
            loop {
                let Node(field, left, right, split, p) = tree[i];
                if field == -1 {
                    sum += p;
                    break;
                }
                // sklearn tree prediction casts its input to float32 before comparison.
                let x = f64::from(input[field as usize] as f32);
                i = if x <= split { left } else { right } as usize;
            }
        }
        Ok(sum / self.0.len() as f64)
    }
}

pub struct VerifiedForest {
    forest: Forest,
    pub threshold: f64,
    parity_rows: usize,
}
impl VerifiedForest {
    pub fn score(&self, input: &Input) -> Result<f64> {
        self.forest.predict(input)
    }
}

pub fn load(dir: &Path) -> Result<VerifiedForest> {
    let registry: Registry =
        serde_json::from_slice(&read_bounded(&dir.join("model_registry.json"), 1_048_576)?)?;
    let model = registry
        .models
        .iter()
        .find(|x| x.id == "random_forest")
        .context("No offline IoT-23 forest")?;
    let bytes = read_bounded(&dir.join("random_forest.json"), 16 * 1024 * 1024)?;
    let checksum = format!("{:x}", Sha256::digest(&bytes));
    ensure!(
        model.native_sha256.as_ref() == Some(&checksum),
        "Forest checksum mismatch"
    );
    let artifact: Artifact = serde_json::from_slice(&bytes)?;
    ensure!(
        artifact.format == "iotguard-rf-v1"
            && artifact.features == FEATURES
            && model.features == FEATURES
            && model.version == "1.0"
            && model.source == "IoT-23 closed-origin 60s v1"
            && model.dtype == "float64"
            && model.units
                == [
                    "count", "bytes", "bytes", "count", "count", "count", "count", "count",
                    "count", "s"
                ],
        "Forest feature contract mismatch"
    );
    ensure!(
        (0.0..=1.0).contains(&artifact.threshold) && artifact.threshold == model.threshold,
        "Invalid forest threshold"
    );
    ensure!(
        (1..=MAX_VECTORS).contains(&artifact.vectors.len()),
        "Invalid parity set size"
    );
    let forest = Forest::checked(artifact.trees)?;
    for (input, expected) in &artifact.vectors {
        let score = forest.predict(input)?;
        ensure!(
            (0.0..=1.0).contains(expected)
                && (score - expected).abs() <= 1e-7
                && (score >= artifact.threshold) == (*expected >= artifact.threshold),
            "Forest parity failed"
        );
    }
    Ok(VerifiedForest {
        forest,
        threshold: artifact.threshold,
        parity_rows: artifact.vectors.len(),
    })
}

pub fn validate(dir: &Path) -> Result<String> {
    Ok(format!("RF {0}/{0}", load(dir)?.parity_rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_inference_matches_threshold_and_refuses_malformed_trees() {
        let leaf = |p| Node(-1, -1, -1, 0.0, p);
        let tree = vec![Node(3, 1, 2, 2.0, 0.0), leaf(0.1), leaf(0.9)];
        let model = Forest::checked(vec![tree.clone()]).unwrap();
        assert_eq!(model.predict(&[2.0; 10]).unwrap(), 0.1);
        assert_eq!(model.predict(&[3.0; 10]).unwrap(), 0.9);
        assert!(model.predict(&[f64::NAN; 10]).is_err());
        assert!(Forest::checked(vec![]).is_err());
        for root in [
            Node(3, 0, 2, 2.0, 0.0),
            Node(3, 1, 1, 2.0, 0.0),
            Node(10, 1, 2, 2.0, 0.0),
            Node(0, 1, 999, 2.0, 0.0),
            leaf(1.5),
        ] {
            let mut bad = tree.clone();
            bad[0] = root;
            assert!(Forest::checked(vec![bad]).is_err());
        }
    }

    #[test]
    fn exported_holdout_matches_python() -> Result<()> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ml/models");
        ensure!(validate(&dir)?.starts_with("RF "), "No parity result");
        Ok(())
    }

    #[test]
    fn checksum_is_verified_before_parsing() -> Result<()> {
        let temp = tempfile::tempdir()?;
        std::fs::write(temp.path().join("model_registry.json"),br#"{"models":[{"id":"random_forest","threshold":0.2,"features":[],"native_sha256":"invalid"}]}"#)?;
        std::fs::write(temp.path().join("random_forest.json"), b"untrusted")?;
        assert!(
            validate(temp.path())
                .unwrap_err()
                .to_string()
                .contains("checksum")
        );
        Ok(())
    }
}
