//! Packages (apps, document bundles) travel as one file: a zip that keeps permissions and links, so that an app
//! still starts after a download. The zip has one top folder with the package's name, which is also what
//! unpacking the download from a browser gives. The same content always packs to the same bytes.
use crate::error::{Error, Result};
use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter};

const S_IFMT: u32 = 0o170000;
const S_IFLNK: u32 = 0o120000;

fn invalid(e: impl std::fmt::Display) -> Error {
    Error::Invalid(format!("app bundle: {e}"))
}

/// Pack the folder `dir` into the zip file `out`, under the top folder `name`.
pub fn pack(dir: &Path, out: &Path, name: &str) -> Result<()> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(invalid("unusable name"));
    }
    let mut zip = ZipWriter::new(File::create(out)?);
    add(&mut zip, dir, name)?;
    zip.finish().map_err(invalid)?;
    Ok(())
}

fn add(zip: &mut ZipWriter<File>, path: &Path, name: &str) -> Result<()> {
    let info = fs::symlink_metadata(path)?;
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(dos_time(info.modified().unwrap_or(UNIX_EPOCH)))
        .unix_permissions(mode_of(&info))
        .large_file(info.len() >= u32::MAX as u64 / 2);
    if info.file_type().is_symlink() {
        let target = fs::read_link(path)?;
        let target = target.to_str().ok_or_else(|| invalid("link target is not UTF-8"))?;
        zip.add_symlink(name, target, options).map_err(invalid)?;
    } else if info.is_dir() {
        zip.add_directory(name, options).map_err(invalid)?;
        let mut children = fs::read_dir(path)?.collect::<io::Result<Vec<_>>>()?;
        children.sort_by_key(|c| c.file_name());
        for child in children {
            let file = child.file_name();
            let file = file.to_str().ok_or_else(|| invalid("file name is not UTF-8"))?;
            add(zip, &child.path(), &format!("{name}/{file}"))?;
        }
    } else if info.is_file() {
        zip.start_file(name, options).map_err(invalid)?;
        io::copy(&mut File::open(path)?, zip)?;
    }
    // sockets and pipes are left out
    Ok(())
}

/// Unpack a packed bundle: the contents of its top folder go into `dest`, which is created.
/// The archive may come from someone else (a share), so nothing is written outside `dest`.
pub fn unpack(archive: &Path, dest: &Path) -> Result<()> {
    let mut zip = ZipArchive::new(File::open(archive)?).map_err(invalid)?;
    fs::create_dir_all(dest)?;
    let mut links: Vec<(PathBuf, String)> = Vec::new();
    let mut folders: Vec<(PathBuf, u32, SystemTime)> = Vec::new();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(invalid)?;
        let inside = Path::new(entry.name());
        if !inside.components().all(|c| matches!(c, Component::Normal(_))) {
            return Err(invalid("entry points outside the bundle"));
        }
        let relative: PathBuf = inside.components().skip(1).collect();
        let mode = entry.unix_mode().unwrap_or(if entry.is_dir() { 0o755 } else { 0o644 });
        let time = entry.last_modified().map(system_time).unwrap_or(UNIX_EPOCH);
        let is_link = mode & S_IFMT == S_IFLNK;
        if relative.as_os_str().is_empty() {
            if !entry.is_dir() {
                return Err(invalid("the top entry is not a folder"));
            }
            folders.push((dest.to_path_buf(), mode, time));
            continue;
        }
        let target = dest.join(&relative);
        if is_link {
            let mut to = String::new();
            io::Read::read_to_string(&mut entry, &mut to)?;
            links.push((target, to));
        } else if entry.is_dir() {
            fs::create_dir_all(&target)?;
            folders.push((target, mode, time));
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut file = File::options().write(true).create_new(true).open(&target)?;
            io::copy(&mut entry, &mut file)?;
            let _ = file.set_modified(time);
            set_mode(&target, mode)?;
        }
    }
    // links come last, so that no file is ever written through one
    for (at, to) in links {
        if let Some(parent) = at.parent() {
            // an earlier link must not lead a later one out of the bundle
            let mut up = parent;
            while up != dest {
                if fs::symlink_metadata(up).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(invalid("link below a link"));
                }
                up = up.parent().ok_or_else(|| invalid("bad link"))?;
            }
            fs::create_dir_all(parent)?;
        }
        make_link(&to, &at)?;
    }
    // innermost first: writing into a folder changes its time, and it may be read-only
    for (path, mode, time) in folders.into_iter().rev() {
        if let Ok(folder) = File::open(&path) {
            let _ = folder.set_modified(time);
        }
        set_mode(&path, mode)?;
    }
    Ok(())
}

#[cfg(unix)]
fn mode_of(info: &fs::Metadata) -> u32 {
    std::os::unix::fs::PermissionsExt::mode(&info.permissions()) & 0o777
}
#[cfg(not(unix))]
fn mode_of(info: &fs::Metadata) -> u32 {
    if info.is_dir() { 0o755 } else { 0o644 }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    // the owner keeps read and write access, so the app can be updated and removed again
    let mode = (mode & 0o777) | if path.is_dir() { 0o700 } else { 0o600 };
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    Ok(())
}
#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn make_link(to: &str, at: &Path) -> Result<()> {
    std::os::unix::fs::symlink(to, at)?;
    Ok(())
}
#[cfg(not(unix))]
fn make_link(_: &str, _: &Path) -> Result<()> {
    Err(invalid("symbolic links are not supported on this system"))
}

// Zip stores civil date and time; UTC is used here. Conversions after Howard Hinnant's algorithms.
fn dos_time(t: SystemTime) -> DateTime {
    let secs = t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    DateTime::from_date_and_time(year as u16, month as u8, day as u8, (rest / 3600) as u8, (rest % 3600 / 60) as u8, (rest % 60) as u8).unwrap_or_default()
}

fn system_time(d: DateTime) -> SystemTime {
    let (y, m, day) = (d.year() as i64 - i64::from(d.month() <= 2), d.month() as i64, d.day() as i64);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let secs = (era * 146_097 + doe - 719_468) * 86_400 + d.hour() as i64 * 3600 + d.minute() as i64 * 60 + d.second() as i64;
    UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn round_trip_keeps_permissions_and_links() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("Game.app");
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fs::create_dir_all(app.join("Contents/Frameworks/X.framework/Versions/A")).unwrap();
        fs::write(app.join("Contents/MacOS/Game"), "#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(app.join("Contents/MacOS/Game"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(app.join("Contents/Info.plist"), "plist").unwrap();
        symlink("A", app.join("Contents/Frameworks/X.framework/Versions/Current")).unwrap();

        let (zip, again) = (tmp.path().join("a.zip"), tmp.path().join("b.zip"));
        pack(&app, &zip, "Game.app").unwrap();
        pack(&app, &again, "Game.app").unwrap();
        assert_eq!(fs::read(&zip).unwrap(), fs::read(&again).unwrap(), "same content, same bytes");

        // under another name, as after a rename in Syncloom
        let out = tmp.path().join("Other.app");
        unpack(&zip, &out).unwrap();
        assert_eq!(fs::metadata(out.join("Contents/MacOS/Game")).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(fs::read_to_string(out.join("Contents/Info.plist")).unwrap(), "plist");
        assert_eq!(fs::read_link(out.join("Contents/Frameworks/X.framework/Versions/Current")).unwrap(), Path::new("A"));
        let script = std::process::Command::new(out.join("Contents/MacOS/Game")).output().unwrap();
        assert_eq!(script.stdout, b"hi\n");
    }

    #[test]
    fn hostile_archives_write_nothing_outside() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("bad.zip");
        let mut zip = ZipWriter::new(File::create(&zip_path).unwrap());
        zip.start_file("App/../../escaped", SimpleFileOptions::default()).unwrap();
        zip.finish().unwrap();
        assert!(unpack(&zip_path, &tmp.path().join("out/App")).is_err());
        assert!(!tmp.path().join("escaped").exists());

        let mut zip = ZipWriter::new(File::create(&zip_path).unwrap());
        zip.add_symlink("App/dir", "/tmp", SimpleFileOptions::default()).unwrap();
        zip.add_symlink("App/dir/planted", "x", SimpleFileOptions::default()).unwrap();
        zip.finish().unwrap();
        assert!(unpack(&zip_path, &tmp.path().join("out2/App")).is_err());
    }
}
