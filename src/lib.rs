mod snitch_gen;
mod root;
mod token_gen;

#[cfg(test)]
mod tests {
    use std::path::Path;
    use crate::snitch_gen::*;

    #[test]
    fn dummy_rust_file() {

        gen_snitch_rust_file(
            Path::new("./out/libdummy_snitch.rs"),
            "/lib64/libsnitch_dummy.so",
            "/home/charlesmounce/RustroverProjects/so_snitch/log.txt",
        ).unwrap(); 
    }

    #[test]
    fn dummy_so_file() {

        gen_snitch_so(
            Path::new("./out/libsnitch_dummy.so"),
            "/lib64/libsnitch_dummy.so",
            "/home/charlesmounce/RustroverProjects/so_snitch/log.txt",
        ).unwrap();
    }
    
    #[test]
    fn install_dummy() {
        
        install_new_snitch(
            Path::new("./"),
            "/lib64/libsnitch_dummy.so",
            "/home/charlesmounce/RustroverProjects/so_snitch/log.txt",
        ).unwrap();
    }
    
    #[test]
    fn remove_dummy() {
        
        uninstall_snitch(
            Path::new("./"),
            "/lib64/libsnitch_dummy.so",
        ).unwrap()
    }
}
