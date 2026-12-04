fn main() {
    println!("cargo:rerun-if-changed=rust/migrations");
}
