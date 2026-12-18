#[allow(unused)]

use crate::root::{RootAccess, require_root};
use crate::token_gen::snitch_rust_token_stream;
use anyhow::{Error, bail};
use goblin::elf::Elf;
use goblin::elf::sym::{STB_GLOBAL, STB_WEAK, STT_FUNC, STT_GNU_IFUNC, STV_DEFAULT, STV_PROTECTED};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::{fs, path};
use uuid::Uuid;

const PRELOAD_PATH: &str = "/etc/ld.so.preload";

const TEMPLATE_CARGO_TOML: &str = include_str!("../templates/Cargo.toml");
const TEMPLATE_CARGO_LOCK: &str = include_str!("../templates/Cargo.lock");

fn extract_exported_functions(so_path: &str) -> anyhow::Result<Vec<String>> {

    let buffer = fs::read(so_path)?;
    let elf = Elf::parse(&buffer)?;

    let mut funcs = HashSet::new();
    for sym in &elf.dynsyms {
        // Only grab defined, global/weak functions (ignore undefined imports)

        let sym_type = sym.st_type();
        let sym_bind = sym.st_bind();
        let visibility = sym.st_visibility();

        if (sym_type == STT_FUNC || sym_type == STT_GNU_IFUNC)
            && sym.st_shndx != 0
            && (sym_bind == STB_GLOBAL || sym_bind == STB_WEAK)
            && (visibility == STV_DEFAULT || visibility == STV_PROTECTED)
        {
            if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                if !name.is_empty() {
                    funcs.insert(name.to_string());
                }
            }
        }
    }
    Ok(funcs.into_iter().collect())
}

pub fn gen_snitch_rust_file(
    output_path: &Path,
    real_so_path: &str,
    log_file_path: &str,
) -> anyhow::Result<()> {

    let symbols = extract_exported_functions(real_so_path)?;
    let tokens = snitch_rust_token_stream(real_so_path, &symbols, &log_file_path);

    let raw_code = tokens.to_string();

    let syntax_tree = match syn::parse2::<syn::File>(tokens) {
        Ok(tree) => tree,
        Err(err) => {
            let debug_path = "/tmp/snitch_debug_unformatted.rs";
            fs::write(debug_path, &raw_code).expect("Failed to write debug file");

            // Let rustfmt pinpoint the exact line and column of the syntax error
            let _ = Command::new("rustfmt")
                .arg(debug_path)
                .status();

            bail!("syn::parse2 failed ({err}). Raw tokens dumped to {debug_path}");
        }
    };

    let formatted_code = prettyplease::unparse(&syntax_tree);
    fs::write(output_path, formatted_code)?;

    Ok(())
}

pub fn gen_snitch_so(
    output_path: &Path,
    real_so_path: &str,
    log_file_path: &str,
) -> anyhow::Result<()> {

    let tmp_dir_string = format!("/tmp/snitch_builder_{}", Uuid::new_v4());
    let tmp_dir = Path::new(&tmp_dir_string);

    if let Err(e) = fs::remove_dir_all(tmp_dir) {
        if e.kind() != ErrorKind::NotFound {
            return Err(Error::from(e));
        }
    }

    let src_dir = tmp_dir.join("src");
    fs::create_dir_all(&src_dir)?;

    fs::write(tmp_dir.join("Cargo.toml"), TEMPLATE_CARGO_TOML)?;
    fs::write(tmp_dir.join("Cargo.lock"), TEMPLATE_CARGO_LOCK)?;
    gen_snitch_rust_file(&tmp_dir.join("src/lib.rs"), real_so_path, log_file_path)?;

    let soname = Path::new(real_so_path)
        .file_name()
        .expect("invalid .so filename")
        .to_str()
        .unwrap();

    let status = Command::new("cargo")
        .arg("build")
        .arg("--release")
        .env("RUSTFLAGS", format!("-C link-arg=-Wl,-soname,{}", soname))
        .current_dir(tmp_dir)
        .status()?;

    if !status.success() {
        bail!("Failed to build snitch:\n{}", status);
    }

    let built_so = tmp_dir.join("target/release/libsnitch_builder.so");
    let staged_so = output_path.with_file_name(format!(
        ".{}.{}.tmp",
        output_path.file_name().unwrap().to_string_lossy(),
        Uuid::new_v4()
    ));

    fs::copy(&built_so, &staged_so)?;
    fs::rename(&staged_so, output_path)?;

    fs::remove_dir_all(tmp_dir)?;

    Ok(())
}

fn get_preload_lines<P: FnMut(&&str) -> bool>(
    filter: P
) -> anyhow::Result<Vec<String>> {

    Ok(match fs::read_to_string(PRELOAD_PATH) {

        Ok(content) => content
            .lines()
            .map(str::trim)
            .filter(filter)
            .map(String::from)
            .collect(),
        Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
        Err(e) => bail!(e),
    })
}

fn write_to_preload(
    lines: &Vec<String>,
    _: &RootAccess,
) -> anyhow::Result<()> {

    let tmp_path = "/etc/.ld.so.preload.snitch.tmp";
    let mut tmp = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(tmp_path)?;

    for line in lines {
        writeln!(tmp, "{line}")?;
    }
    tmp.sync_all()?;

    fs::set_permissions(tmp_path, fs::Permissions::from_mode(0o755))?;
    fs::rename(tmp_path, "/etc/ld.so.preload")?;

    Ok(())
}

fn install_snitch(
    snitch_path: &Path,
    root_access: &RootAccess,
) -> anyhow::Result<()> {

    let snitch_path_str = path::absolute(snitch_path)?.to_string_lossy().to_string();

    let mut lines = get_preload_lines(|l| !l.is_empty() && !l.starts_with('#') && *l != snitch_path_str)?;
    lines.push(snitch_path_str.clone());

    write_to_preload(&lines, root_access)?;

    Ok(())
}

fn create_log_file(log_file_path: &str) -> anyhow::Result<()> {

    let _ = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_file_path)?;
    fs::set_permissions(log_file_path, fs::Permissions::from_mode(0o666))?;

    Ok(())
}

pub fn install_new_snitch(
    snitch_directory: &Path,
    real_so_path: &str,
    log_file_path: &str,
) -> anyhow::Result<()> {

    let real_so_name = Path::new(real_so_path)
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("invalid .so filename"))?;

    let root = require_root()?;

    let snitch_path = snitch_directory.join(real_so_name);

    gen_snitch_so(
        &snitch_path,
        real_so_path,
        log_file_path,
    )?;

    create_log_file(log_file_path)?;
    install_snitch(&snitch_path, &root)?;

    Ok(())
}

pub fn uninstall_snitch(
    snitch_directory: &Path,
    real_so_path: &str,
) -> anyhow::Result<()> {

    let real_so_name = Path::new(real_so_path)
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("invalid .so filename"))?;

    let root = require_root()?;

    let snitch_path = snitch_directory.join(real_so_name);
    let snitch_path_str = path::absolute(snitch_path)?.to_string_lossy().to_string();

    write_to_preload(
        &get_preload_lines(|l| !l.is_empty() && !l.starts_with('#') && *l != snitch_path_str)?,
        &root,
    )?;

    Ok(())
}