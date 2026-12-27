//! Computes `crc32c` over one buffer of SIZE bytes CALLS times, to count its
//! cost per call under `perf stat`:
//! `cargo run --release -p riscsi-iscsi --example crc32c_cost -- SIZE CALLS`.

use std::hint::black_box;
use std::process::ExitCode;

use riscsi_iscsi::crc32c;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [size, calls] = args.as_slice() else {
        eprintln!("usage: crc32c_cost SIZE CALLS");
        return ExitCode::from(2);
    };
    let (Ok(size), Ok(calls)) = (size.parse::<usize>(), calls.parse::<u64>()) else {
        eprintln!("SIZE and CALLS must be unsigned integers");
        return ExitCode::from(2);
    };
    let buf: Vec<u8> = (0..size).map(|idx| idx as u8).collect();
    let mut folded = 0u32;
    for _ in 0..calls {
        folded ^= crc32c(black_box(&buf));
    }
    println!("{folded:08x}");
    ExitCode::SUCCESS
}
