
#[non_exhaustive]
pub struct RootAccess { _priv: () }

pub fn require_root() -> anyhow::Result<RootAccess> {

    let euid = unsafe { libc::geteuid() };
    if euid != 0 {

        eprintln!("Error: updating /etc/ld.so.preload requires root. rerun with sudo");
        std::process::exit(1);
    }

    Ok(RootAccess{ _priv: () })
}