// Build script for Specter
//
// Note: Shell completions can be generated at runtime using:
//   specter --generate
// Or by using clap-complete directly.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Completions are generated at runtime
}
