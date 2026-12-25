//! cargo run --release --no-default-features --example profile -- texts.json
use std::time::Instant;

fn main() {
    let path = std::env::args().nth(1).expect("path to a JSON array of record texts");
    let texts: Vec<String> = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for _ in 0..3 {
        let started = Instant::now();
        let parsed: usize = texts.iter().map(|t| serde_json::from_str::<serde_json::Value>(t).is_ok() as usize).sum();
        let parse = started.elapsed();
        let started = Instant::now();
        let normalized: usize =
            texts.iter().map(|t| eventlens_native::normalize::normalize_json(t, Some(1)).is_some() as usize).sum();
        let full = started.elapsed();
        println!("{} records: serde_json Value {:?}, full normalize {:?} ({parsed}/{normalized})", texts.len(), parse, full);
    }
}
