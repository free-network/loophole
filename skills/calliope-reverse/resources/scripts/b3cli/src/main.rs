use std::io::Read;
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: b3cli <file>... | -   (reads stdin for '-')");
        std::process::exit(2);
    }
    for a in args {
        let data = if a == "-" {
            let mut v = Vec::new();
            std::io::stdin().read_to_end(&mut v).unwrap();
            v
        } else {
            std::fs::read(&a).unwrap_or_else(|e| { eprintln!("{a}: {e}"); std::process::exit(1) })
        };
        println!("{}", blake3::hash(&data).to_hex());
    }
}
