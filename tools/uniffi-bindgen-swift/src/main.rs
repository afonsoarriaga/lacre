//! Generates Swift bindings for lacre-ffi. Run by scripts/build-xcframework.sh.

fn main() {
    uniffi::uniffi_bindgen_swift();
}
