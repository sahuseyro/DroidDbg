//! The key devices on other machines must hold to connect here.
//!
//! It is made once and kept in the home directory, so that the address
//! line a person pasted into their phone goes on working when this server
//! is started again.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;

use droiddbg_proto::secure::Key;

fn key_file() -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))?;
    Ok(PathBuf::from(home).join(".droiddbg").join("remote.key"))
}

/// The key of this machine, made now if there is none yet.
pub fn key() -> io::Result<Key> {
    let path = key_file()?;
    if let Ok(text) = fs::read_to_string(&path) {
        return Key::parse(&text).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} does not hold a key; delete it to make a new one",
                    path.display()
                ),
            )
        });
    }
    let key = Key::generate()?;
    if let Some(dir) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    writeln!(file, "{key}")?;
    Ok(key)
}
