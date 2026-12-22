#[allow(unused)]

use crate::root::{RootAccess, require_root};
use crate::token_gen::snitch_rust_token_stream;
use anyhow::{anyhow, bail};
use goblin::elf::sym::{STB_GLOBAL, STB_WEAK, STT_FUNC, STT_GNU_IFUNC, STV_DEFAULT, STV_PROTECTED};
use goblin::elf::symver::{VERSYM_VERSION, Versym};
use goblin::elf::{Elf, Sym};
use std::collections::{BTreeMap, HashSet};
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

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExportedSymbol {

    pub name: String,
    pub version: Option<String>,
    pub default: bool,
}

fn extract_version_names(
    elf: &Elf,
) -> Option<BTreeMap<u16, String>> {

    elf.verdef.as_ref().map(|verdef| {

        verdef.iter().map(|def| {

            def.iter().next().map(|aux| {
                elf.dynstrtab.get_at(aux.vda_name).map(|name| {

                    (def.vd_ndx & VERSYM_VERSION, name.to_string())
                })
            })
        }).flatten().flatten().collect()
    })
}

fn should_export_symbol(
    sym: &Sym,
    vs: &Option<Versym>
) -> bool {

    let (sym_type, sym_bind, visibility) = (sym.st_type(), sym.st_bind(), sym.st_visibility());


    (sym_type == STT_FUNC || sym_type == STT_GNU_IFUNC)               // Code object or indirect code object
        && sym.st_shndx != 0                                          // Not an undefined reference
        && (sym_bind == STB_GLOBAL || sym_bind == STB_WEAK)           // Not a local object
        && (visibility == STV_DEFAULT || visibility == STV_PROTECTED) // Visible object
        && vs.as_ref().is_none_or(|v| { v.version() != 0 })            // Version does not indicate local object
}

fn symbol_name(
    elf: &Elf,
    sym: &Sym
) -> Option<String> {

    if let Some(name) = elf.dynstrtab.get_at(sym.st_name)
        && !name.is_empty()
    { Some(name.to_string()) } else { None }
}

fn symbol_version(
    versioning: Option<(&Versym, &BTreeMap<u16, String>)>,
) -> anyhow::Result<Option<String>> {

    versioning.map_or(Ok(None), |(vs, version_names)| {

        match vs.version() {

            0 => Err(anyhow!("attempted to get version from local symbol")),
            1 => Ok(None),
            version_idx => {

                version_names
                    .get(&version_idx)
                    .ok_or(anyhow!("Missing definition for version index {version_idx}"))
                    .map(|version| { Some(version.to_string()) })
            }
        }
    })
}

fn symbol_is_default(
    elf: &Elf,
    vs: &Option<Versym>
) -> bool {

    vs.as_ref().is_none_or(|versym| {

        versym.version() == 1 || !versym.is_hidden()
    })
}

fn extract_exported_symbols(so_path: &str) -> anyhow::Result<Vec<ExportedSymbol>> {

    let buffer = fs::read(so_path)?;
    let elf = Elf::parse(&buffer)?;

    let mut funcs = HashSet::new();
    let version_names = extract_version_names(&elf);

    for (idx, sym) in elf.dynsyms.iter().enumerate() {

        let versym = &elf.versym.as_ref().map(|versym| { versym.get_at(idx) }).flatten();

        if !should_export_symbol(&sym, versym) { continue; }

        let Some(name) = symbol_name(&elf, &sym) else { continue; };
        let version = symbol_version(versym.as_ref().zip(version_names.as_ref()))?;
        let default = symbol_is_default(&elf, versym);

        funcs.insert(
            ExportedSymbol {

                name,
                version,
                default
            }
        );
    }

    Ok(funcs.into_iter().collect())
}

pub fn gen_snitch_rust_file(
    output_path: &Path,
    real_so_path: &str,
    log_file_path: &str,
) -> anyhow::Result<()> {

    let symbols = extract_exported_symbols(real_so_path)?;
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
            return Err(anyhow!(e));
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