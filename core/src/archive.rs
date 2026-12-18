//! Several files, or a message with files, as one tar archive (UX §4, DECISIONS D18).
//!
//! An OpenPGP message carries exactly one piece of data, so tools that send several put them in
//! an archive first: GnuPG's `gpgtar` and Kleopatra encrypt a tar. Lacre does the same, with the
//! message's text as `Message.txt` next to the files. Anyone can open the result: `gpgtar
//! --decrypt`, or `gpg --decrypt` and then any archive tool.
//!
//! Reading never touches the disk: entries are listed in memory, regular files only, and each is
//! saved only where the user chooses. Names lose their folders and are made safe to suggest.

use std::collections::HashSet;
use std::io::Read;

use anyhow::bail;
use zeroize::Zeroizing;

use crate::message::{MAX_CONTENT, safe_file_name};

/// The message's text inside the archive.
pub const MESSAGE_NAME: &str = "Message.txt";
/// What the archive is called inside the OpenPGP message, and the name suggested for it.
pub const ARCHIVE_NAME: &str = "Message.tar";
/// More entries than this isn't something a person attached: it's read as a plain file.
pub const MAX_FILES: usize = 1000;

/// What was in an archive.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Contents {
    /// `Message.txt`, when there is one and it is text.
    pub text: Option<String>,
    /// Every other regular file, with a name safe to suggest (no folders, no duplicates).
    pub files: Vec<(String, Vec<u8>)>,
}

/// Put `text` (as `Message.txt`, if any) and `files` (name, bytes) in a tar archive. Names keep
/// only their last part and are made unique ("Report (2).pdf").
pub fn make(text: Option<&str>, files: &[(&str, &[u8])]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    if files.len() > MAX_FILES {
        bail!("Lacre can send at most {MAX_FILES} files at once");
    }
    let total = text.map_or(0, str::len) + files.iter().map(|(_, d)| d.len()).sum::<usize>();
    if total > MAX_CONTENT {
        bail!("These files are too big to send together");
    }
    let mut names = Names::default();
    let mut tar = tar::Builder::new(Vec::with_capacity(total + 1024 * (files.len() + 2)));
    let mtime = crate::keys::now();
    let mut add = |name: &str, data: &[u8]| -> anyhow::Result<()> {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(u64::from(mtime));
        header.set_entry_type(tar::EntryType::Regular);
        tar.append_data(&mut header, name, data)?;
        Ok(())
    };
    if let Some(text) = text {
        let text = crate::message::with_final_newline(text);
        add(&names.unique(MESSAGE_NAME), text.as_bytes())?;
    }
    for (name, data) in files {
        let name = safe_file_name(name).unwrap_or_else(|| "File".into());
        add(&names.unique(&name), data)?;
    }
    Ok(Zeroizing::new(tar.into_inner()?))
}

/// Whether `data` starts like a tar archive (a ustar or GNU header).
pub fn looks_like_archive(data: &[u8]) -> bool {
    data.len() >= 512 && &data[257..262] == b"ustar"
}

/// Read an archive made by Lacre, `gpgtar` or any tar tool. `None` if it isn't one, is damaged,
/// or holds no files: then it's shown as the plain file it is.
pub fn read(data: &[u8]) -> Option<Contents> {
    if !looks_like_archive(data) {
        return None;
    }
    let mut archive = tar::Archive::new(data);
    let mut contents = Contents::default();
    let mut names = Names::default();
    let mut count = 0;
    for entry in archive.entries().ok()? {
        let mut entry = entry.ok()?;
        // Folders, links and anything else that isn't a file are left out.
        if !matches!(
            entry.header().entry_type(),
            tar::EntryType::Regular | tar::EntryType::Continuous
        ) {
            continue;
        }
        count += 1;
        if count > MAX_FILES {
            return None;
        }
        let path = entry.path().ok()?.to_string_lossy().into_owned();
        let size = usize::try_from(entry.size()).ok()?;
        let mut bytes = Vec::with_capacity(size.min(data.len()));
        entry.read_to_end(&mut bytes).ok()?;
        // Cut short: the archive is damaged.
        if bytes.len() != size {
            return None;
        }
        if path == MESSAGE_NAME && contents.text.is_none() && std::str::from_utf8(&bytes).is_ok() {
            contents.text = String::from_utf8(bytes).ok();
            continue;
        }
        let name = safe_file_name(&path).unwrap_or_else(|| "File".into());
        contents.files.push((names.unique(&name), bytes));
    }
    (contents.text.is_some() || !contents.files.is_empty()).then_some(contents)
}

/// File names already used, to make the next one unique.
#[derive(Default)]
struct Names(HashSet<String>);

impl Names {
    fn unique(&mut self, name: &str) -> String {
        let (stem, ext) = match name.rfind('.') {
            Some(i) if i > 0 => (&name[..i], &name[i..]),
            _ => (name, ""),
        };
        let mut candidate = name.to_string();
        let mut n = 2;
        while !self.0.insert(candidate.to_lowercase()) {
            candidate = format!("{stem} ({n}){ext}");
            n += 1;
        }
        candidate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_and_files_round_trip() {
        let tar = make(
            Some("Hi Joana,\nthe report is attached."),
            &[
                ("Report.pdf", b"%PDF-1.7"),
                ("photo.jpg", &[0xff, 0xd8, 0xff]),
            ],
        )
        .unwrap();
        assert!(looks_like_archive(&tar));
        let read = read(&tar).unwrap();
        assert_eq!(
            read.text.as_deref(),
            Some("Hi Joana,\nthe report is attached.\n")
        );
        assert_eq!(
            read.files,
            vec![
                ("Report.pdf".to_string(), b"%PDF-1.7".to_vec()),
                ("photo.jpg".to_string(), vec![0xff, 0xd8, 0xff]),
            ]
        );
    }

    #[test]
    fn files_without_text() {
        let tar = make(None, &[("a.txt", b"a"), ("b.txt", b"b")]).unwrap();
        let read = read(&tar).unwrap();
        assert_eq!(read.text, None);
        assert_eq!(read.files.len(), 2);
    }

    #[test]
    fn names_lose_folders_and_stay_unique() {
        let tar = make(
            Some("text"),
            &[
                ("../../etc/passwd", b"1"),
                ("Report.pdf", b"2"),
                ("report.pdf", b"3"),
                ("Message.txt", b"4"),
                (".hidden", b"5"),
            ],
        )
        .unwrap();
        let names: Vec<String> = read(&tar).unwrap().files.into_iter().map(|f| f.0).collect();
        assert_eq!(
            names,
            [
                "passwd",
                "Report.pdf",
                "report (2).pdf",
                "Message (2).txt",
                "File"
            ]
        );
    }

    #[test]
    fn long_names_survive() {
        let long = format!("{}.pdf", "a".repeat(180));
        let tar = make(None, &[(&long, b"x")]).unwrap();
        assert_eq!(read(&tar).unwrap().files[0].0, long);
    }

    #[test]
    fn folders_and_links_from_other_tools_are_left_out() {
        let mut tar = tar::Builder::new(Vec::new());
        let mut dir = tar::Header::new_ustar();
        dir.set_entry_type(tar::EntryType::Directory);
        dir.set_size(0);
        dir.set_mode(0o755);
        tar.append_data(&mut dir, "photos/", &[][..]).unwrap();
        let mut link = tar::Header::new_ustar();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_size(0);
        link.set_mode(0o777);
        tar.append_link(&mut link, "photos/key", "/Users/someone/.ssh/id_ed25519")
            .unwrap();
        let mut file = tar::Header::new_ustar();
        file.set_size(3);
        file.set_mode(0o644);
        tar.append_data(&mut file, "photos/one.jpg", &b"jpg"[..])
            .unwrap();
        let read = read(&tar.into_inner().unwrap()).unwrap();
        assert_eq!(read.files, vec![("one.jpg".to_string(), b"jpg".to_vec())]);
    }

    #[test]
    fn not_an_archive() {
        assert_eq!(read(b"just some text"), None);
        assert_eq!(read(&[0u8; 2048]), None);
        let mut damaged = make(None, &[("a.txt", &[7u8; 4000])]).unwrap().to_vec();
        damaged.truncate(1500);
        assert_eq!(read(&damaged), None);
    }
}
