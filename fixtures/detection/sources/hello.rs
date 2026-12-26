fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    println!("{} {}", arguments.len(), arguments[0]);
}
