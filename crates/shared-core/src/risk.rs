use crate::Risk;

/// Scores are in points, not probabilities. Only finite observations participate.
pub fn score(inputs: [Option<f64>; 3], weights: [f64; 3]) -> Risk {
    let inputs = inputs.map(|p| p.filter(|n| n.is_finite()).map(|n| n.clamp(0.0, 100.0)));
    let mut weights = weights.map(|w| if w.is_finite() && w > 0.0 { w } else { 0.0 });
    let max = weights.into_iter().fold(0.0, f64::max);
    if max > 0.0 {
        weights = weights.map(|w| w / max);
    }
    let total = weights.iter().sum::<f64>();
    let observed = inputs
        .iter()
        .zip(weights)
        .filter_map(|(n, w)| n.map(|_| w))
        .sum::<f64>();
    let mut risk = Risk {
        rule: inputs[0],
        anomaly: inputs[1],
        intelligence: inputs[2],
        ..Default::default()
    };
    if observed > 0.0 {
        risk.completeness = observed / total;
        risk.contributions = std::array::from_fn(|i| inputs[i].map(|v| v * weights[i] / observed));
        risk.score = Some(
            risk.contributions
                .iter()
                .flatten()
                .sum::<f64>()
                .round()
                .clamp(0., 100.) as u8,
        );
    }
    risk
}
