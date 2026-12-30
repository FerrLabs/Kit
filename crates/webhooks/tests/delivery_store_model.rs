use std::collections::VecDeque;
use std::time::Duration;

use ferrlabs_webhooks::{DeliveryStore, InMemoryDeliveryStore};

const IDS: [&str; 4] = ["a", "b", "c", "d"];
const LONG_TTL: Duration = Duration::from_secs(24 * 60 * 60);

struct Model {
    cap: usize,
    order: VecDeque<usize>,
}

impl Model {
    fn record(&mut self, id: usize) -> bool {
        if self.order.contains(&id) {
            return false;
        }
        if self.order.len() >= self.cap {
            self.order.pop_front();
        }
        self.order.push_back(id);
        true
    }
}

fn sequences(len: usize) -> impl Iterator<Item = Vec<usize>> {
    let total = IDS.len().pow(u32::try_from(len).unwrap());
    (0..total).map(move |mut n| {
        let mut seq = Vec::with_capacity(len);
        for _ in 0..len {
            seq.push(n % IDS.len());
            n /= IDS.len();
        }
        seq
    })
}

#[test]
fn store_matches_a_bounded_fifo_set_for_every_short_sequence() {
    for cap in 0..=5 {
        for len in 0..=6 {
            for seq in sequences(len) {
                let store = InMemoryDeliveryStore::with_limits(LONG_TTL, cap);
                let mut model = Model {
                    cap: cap.max(1),
                    order: VecDeque::new(),
                };
                for &id in &seq {
                    assert_eq!(
                        store.record(IDS[id]),
                        model.record(id),
                        "cap {cap} seq {seq:?}"
                    );
                    for (i, name) in IDS.iter().enumerate() {
                        assert_eq!(
                            store.seen(name),
                            model.order.contains(&i),
                            "cap {cap} seq {seq:?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn zero_ttl_never_deduplicates() {
    for len in 0..=6 {
        for seq in sequences(len) {
            let store = InMemoryDeliveryStore::with_limits(Duration::ZERO, 3);
            for &id in &seq {
                assert!(store.record(IDS[id]), "seq {seq:?}");
                assert!(!store.seen(IDS[id]), "seq {seq:?}");
            }
        }
    }
}
