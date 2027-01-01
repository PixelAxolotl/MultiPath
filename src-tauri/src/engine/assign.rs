//! Pure decision of which network holds which VPN config.

use std::collections::{HashMap, HashSet};

/// `preferred` entries that exist, in order, then the other existing ones in their own order.
pub fn ordered(preferred: &[String], existing: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in preferred {
        if existing.contains(item) && !out.contains(item) {
            out.push(item.clone());
        }
    }
    for item in existing {
        if !out.contains(item) {
            out.push(item.clone());
        }
    }
    out
}

pub struct Inputs<'a> {
    /// Present and enabled networks, best first.
    pub networks: &'a [String],
    /// Configs, best first.
    pub configs: &'a [String],
    /// Network -> config currently held.
    pub held: &'a HashMap<String, String>,
    /// Networks whose held config isn't working now.
    pub failing: &'a HashSet<String>,
    /// (network, config) pairs that failed recently.
    pub failed: &'a HashSet<(String, String)>,
    /// Turning on, or the user reordered: rematch from the top.
    pub rematch: bool,
}

/// Decides which network holds which config.
pub fn assign(inputs: &Inputs) -> HashMap<String, String> {
    let mut assigned: HashMap<String, String> = HashMap::new();
    let mut owners: HashMap<String, String> = HashMap::new();
    if !inputs.rematch {
        for network in inputs.networks {
            if let Some(config) = inputs.held.get(network) {
                if inputs.configs.contains(config) && !owners.contains_key(config) {
                    assigned.insert(network.clone(), config.clone());
                    owners.insert(config.clone(), network.clone());
                }
            }
        }
    }

    for (index, network) in inputs.networks.iter().enumerate() {
        let failed_on = |config: &str| {
            inputs
                .failed
                .contains(&(network.clone(), config.to_owned()))
        };
        if let Some(current) = assigned.get(network).cloned() {
            if inputs.failing.contains(network) {
                let spare = inputs
                    .configs
                    .iter()
                    .find(|config| !owners.contains_key(*config) && !failed_on(config));
                if let Some(spare) = spare {
                    owners.remove(&current);
                    assigned.insert(network.clone(), spare.clone());
                    owners.insert(spare.clone(), network.clone());
                }
            }
            continue;
        }

        let preferred = inputs
            .configs
            .iter()
            .find(|config| !owners.contains_key(*config) && !failed_on(config))
            .or_else(|| {
                inputs
                    .configs
                    .iter()
                    .find(|config| !owners.contains_key(*config))
            });
        if let Some(config) = preferred {
            assigned.insert(network.clone(), config.clone());
            owners.insert(config.clone(), network.clone());
            continue;
        }

        let donor = inputs.networks[index + 1..]
            .iter()
            .rev()
            .find(|other| assigned.contains_key(*other));
        if let Some(donor) = donor {
            if let Some(config) = assigned.remove(donor) {
                owners.insert(config.clone(), network.clone());
                assigned.insert(network.clone(), config);
            }
        }
    }
    assigned
}

#[cfg(test)]
mod tests {
    use super::{assign, ordered, Inputs};
    use std::collections::{HashMap, HashSet};

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    fn map(entries: &[(&str, &str)]) -> HashMap<String, String> {
        entries
            .iter()
            .map(|(network, config)| ((*network).to_owned(), (*config).to_owned()))
            .collect()
    }

    fn set(items: &[&str]) -> HashSet<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    fn pairs(entries: &[(&str, &str)]) -> HashSet<(String, String)> {
        entries
            .iter()
            .map(|(network, config)| ((*network).to_owned(), (*config).to_owned()))
            .collect()
    }

    fn run(
        networks: &[&str],
        configs: &[&str],
        held: &[(&str, &str)],
        failing: &[&str],
        failed: &[(&str, &str)],
        rematch: bool,
    ) -> HashMap<String, String> {
        let networks = strings(networks);
        let configs = strings(configs);
        let held = map(held);
        let failing = set(failing);
        let failed = pairs(failed);
        assign(&Inputs {
            networks: &networks,
            configs: &configs,
            held: &held,
            failing: &failing,
            failed: &failed,
            rematch,
        })
    }

    #[test]
    fn matches_from_the_top() {
        assert_eq!(
            run(&["A", "B"], &["c1", "c2"], &[], &[], &[], true),
            map(&[("A", "c1"), ("B", "c2")])
        );
    }

    #[test]
    fn a_new_network_takes_a_spare_and_moves_nobody() {
        assert_eq!(
            run(&["A", "B"], &["c1", "c2"], &[("A", "c1")], &[], &[], false),
            map(&[("A", "c1"), ("B", "c2")])
        );
        assert_eq!(
            run(&["A", "B"], &["c1", "c2"], &[("B", "c1")], &[], &[], false),
            map(&[("A", "c2"), ("B", "c1")])
        );
    }

    #[test]
    fn a_leaving_network_frees_its_config_for_the_next() {
        assert_eq!(
            run(
                &["A", "C"],
                &["c1", "c2"],
                &[("A", "c1"), ("B", "c2")],
                &[],
                &[],
                false
            ),
            map(&[("A", "c1"), ("C", "c2")])
        );
    }

    #[test]
    fn a_better_network_takes_from_the_worst() {
        assert_eq!(
            run(
                &["A", "B", "C"],
                &["c1", "c2"],
                &[("B", "c1"), ("C", "c2")],
                &[],
                &[],
                false
            ),
            map(&[("A", "c2"), ("B", "c1")])
        );
    }

    #[test]
    fn a_worse_network_takes_from_nobody() {
        assert_eq!(
            run(&["A", "B"], &["c1"], &[("A", "c1")], &[], &[], false),
            map(&[("A", "c1")])
        );
    }

    #[test]
    fn a_failing_network_moves_to_a_spare() {
        assert_eq!(
            run(
                &["A"],
                &["c1", "c2"],
                &[("A", "c1")],
                &["A"],
                &[("A", "c1")],
                false
            ),
            map(&[("A", "c2")])
        );
        assert_eq!(
            run(
                &["A", "B"],
                &["c1", "c2"],
                &[("A", "c1")],
                &["A"],
                &[("A", "c1")],
                false
            ),
            map(&[("A", "c2"), ("B", "c1")])
        );
    }

    #[test]
    fn a_failing_network_without_a_spare_keeps_its_config() {
        assert_eq!(
            run(
                &["A"],
                &["c1"],
                &[("A", "c1")],
                &["A"],
                &[("A", "c1")],
                false
            ),
            map(&[("A", "c1")])
        );
    }

    #[test]
    fn a_recently_failed_config_isnt_picked_again_while_failing() {
        assert_eq!(
            run(
                &["A"],
                &["c1", "c2"],
                &[("A", "c1")],
                &["A"],
                &[("A", "c2")],
                false
            ),
            map(&[("A", "c1")])
        );
    }

    #[test]
    fn reordering_rematches() {
        assert_eq!(
            run(
                &["B", "A"],
                &["c1", "c2"],
                &[("A", "c1"), ("B", "c2")],
                &[],
                &[],
                true
            ),
            map(&[("B", "c1"), ("A", "c2")])
        );
        assert_eq!(
            run(
                &["A", "B"],
                &["c2", "c1"],
                &[("A", "c1"), ("B", "c2")],
                &[],
                &[],
                true
            ),
            map(&[("A", "c2"), ("B", "c1")])
        );
    }

    fn selections(items: &[&str], max: usize) -> Vec<Vec<String>> {
        fn go(
            items: &[&str],
            used: &mut [bool],
            current: &mut Vec<String>,
            max: usize,
            out: &mut Vec<Vec<String>>,
        ) {
            out.push(current.clone());
            if current.len() == max {
                return;
            }
            for (i, item) in items.iter().enumerate() {
                if !used[i] {
                    used[i] = true;
                    current.push((*item).to_owned());
                    go(items, used, current, max, out);
                    current.pop();
                    used[i] = false;
                }
            }
        }
        let mut out = Vec::new();
        let mut used = vec![false; items.len()];
        let mut current = Vec::new();
        go(items, &mut used, &mut current, max, &mut out);
        out
    }

    #[test]
    fn no_config_is_held_twice() {
        let all_configs = strings(&["c1", "c2", "c3"]);
        let networks = selections(&["A", "B", "C", "D"], 4);
        let configs = selections(&["c1", "c2", "c3"], 3);
        let failing = HashSet::new();
        let failed = HashSet::new();
        for networks in &networks {
            let slots = 4usize.pow(networks.len() as u32);
            for mask in 0..slots {
                let mut rest = mask;
                let mut held = HashMap::new();
                for network in networks {
                    let choice = rest % 4;
                    rest /= 4;
                    if choice > 0 {
                        held.insert(network.clone(), all_configs[choice - 1].clone());
                    }
                }
                for configs in &configs {
                    let assigned = assign(&Inputs {
                        networks,
                        configs,
                        held: &held,
                        failing: &failing,
                        failed: &failed,
                        rematch: false,
                    });
                    let mut unique = HashSet::new();
                    for (network, config) in &assigned {
                        assert!(networks.contains(network));
                        assert!(configs.contains(config));
                        assert!(unique.insert(config), "duplicate config {config}");
                    }
                }
            }
        }
    }

    #[test]
    fn ordered_keeps_unknown_entries_last() {
        let preferred = strings(&["b", "gone", "a"]);
        let existing = strings(&["a", "c", "b"]);
        assert_eq!(ordered(&preferred, &existing), strings(&["b", "a", "c"]));
    }
}
