//! Routing and pasting paths without treating another machine's files as local.

use herdr_shell::DraggedPaths;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(super) const LABEL_DROP_DIR: &str = "herdr.drop_dir";
pub(super) const LABEL_DROP_GUEST_DIR: &str = "herdr.drop_guest_dir";
pub(super) const LABEL_DROP_PASSTHROUGH: &str = "herdr.drop_passthrough";
pub(super) const MAX_STAGE_BYTES: u64 = 50 * 1024 * 1024;
pub(super) const DROP_TTL: Duration = Duration::from_secs(24 * 60 * 60);

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DropStageConfig {
    pub(super) drop_dir: PathBuf,
    pub(super) drop_guest_dir: String,
    pub(super) drop_passthrough: Option<PathBuf>,
}

fn valid_abs_host_path(raw: &str) -> Option<PathBuf> {
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return None;
    }
    let path = Path::new(raw);
    if !path.is_absolute() || path.parent().is_none() {
        return None;
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    Some(path.to_path_buf())
}

fn valid_abs_guest_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.chars().any(char::is_control) || !raw.starts_with('/') {
        return None;
    }
    if raw.split('/').any(|seg| seg == "..") {
        return None;
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_owned())
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

impl DropStageConfig {
    pub(super) fn from_labels(
        drop_dir: Option<&str>,
        drop_guest_dir: Option<&str>,
        drop_passthrough: Option<&str>,
    ) -> Option<Self> {
        let drop_dir = valid_abs_host_path(drop_dir?)?;
        let drop_guest_dir = valid_abs_guest_path(drop_guest_dir?)?;
        let drop_passthrough = drop_passthrough.and_then(valid_abs_host_path);
        Some(Self { drop_dir, drop_guest_dir, drop_passthrough })
    }

    pub(super) fn for_terminal(address: &str) -> Option<Self> {
        if address.contains('/') {
            return None;
        }
        let drop_dir = crate::mods::terminal_label(address, LABEL_DROP_DIR);
        let drop_guest_dir = crate::mods::terminal_label(address, LABEL_DROP_GUEST_DIR);
        let drop_passthrough = crate::mods::terminal_label(address, LABEL_DROP_PASSTHROUGH);
        Self::from_labels(drop_dir.as_deref(), drop_guest_dir.as_deref(), drop_passthrough.as_deref())
    }

    pub(super) fn matches_passthrough(&self, path: &Path) -> bool {
        let Some(prefix) = self.drop_passthrough.as_deref() else {
            return false;
        };
        let norm_prefix = normalize_path(prefix);
        let norm_path = normalize_path(path);
        if !norm_path.starts_with(&norm_prefix) {
            return false;
        }
        match (std::fs::canonicalize(path), std::fs::canonicalize(prefix)) {
            (Ok(canon_path), Ok(canon_prefix)) => canon_path.starts_with(&canon_prefix),
            _ => false,
        }
    }

    pub(super) fn guest_path(&self, staged_name: &str) -> String {
        format!("{}/{staged_name}", self.drop_guest_dir)
    }
}

fn size_limit_message(max_bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    if max_bytes >= MIB && max_bytes.is_multiple_of(MIB) {
        format!("File exceeds the {} MiB drop limit.", max_bytes / MIB)
    } else {
        format!("File exceeds the {max_bytes}-byte drop limit.")
    }
}

fn truncate_utf8_filename(name: &str, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name.to_owned();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(idx) if idx > 0 && name.len() - idx <= 16 && !name[idx..].contains(' ') => (&name[..idx], &name[idx..]),
        _ => (name, ""),
    };
    let budget = max_bytes.saturating_sub(ext.len());
    let mut end = 0;
    for (idx, ch) in stem.char_indices() {
        let next = idx + ch.len_utf8();
        if next > budget {
            break;
        }
        end = next;
    }
    if end == 0 {
        return format!("file{ext}");
    }
    format!("{}{ext}", &stem[..end])
}

pub(super) fn sanitize_filename(name: &str) -> String {
    let mut cleaned = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_control() || matches!(ch, '/' | '\\' | '\0') {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
    }
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        return "file".to_owned();
    }
    truncate_utf8_filename(trimmed, 180)
}

fn ensure_drop_dir(dir: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::other("drop staging directory must be a real directory"));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir)?;
        }
        Err(e) => return Err(e),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub(super) fn prune_expired_drops(dir: &Path, now: SystemTime, ttl: Duration) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if now.duration_since(modified).is_ok_and(|age| age >= ttl) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

fn create_unique_file(dir: &Path, name: &str) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(dir.join(name))
}

fn next_staged_filename(raw_name: &str) -> String {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{stamp}-{seq}-{}", sanitize_filename(raw_name))
}

fn stage_single_file(cfg: &DropStageConfig, path: &Path, max_bytes: u64) -> Result<String, String> {
    let src = std::fs::File::open(path).map_err(|e| format!("Cannot read file: {e}"))?;
    let fmeta = src.metadata().map_err(|e| format!("Cannot inspect file: {e}"))?;
    if fmeta.is_dir() {
        return Err("Copying folders into this terminal is not supported.".to_owned());
    }
    if !fmeta.is_file() {
        return Err("Only regular files can be dropped into this terminal.".to_owned());
    }
    if fmeta.len() > max_bytes {
        return Err(size_limit_message(max_bytes));
    }
    let raw_name = path.file_name().map(|n| n.to_string_lossy()).unwrap_or_default();
    let staged_name = next_staged_filename(&raw_name);
    let dest_path = cfg.drop_dir.join(&staged_name);
    let mut dst = create_unique_file(&cfg.drop_dir, &staged_name)
        .map_err(|e| format!("Cannot stage file: {e}"))?;
    let mut reader = src.take(max_bytes.saturating_add(1));
    match std::io::copy(&mut reader, &mut dst) {
        Ok(copied) if copied <= max_bytes => Ok(cfg.guest_path(&staged_name)),
        Ok(_) => {
            drop(dst);
            let _ = std::fs::remove_file(&dest_path);
            Err(size_limit_message(max_bytes))
        }
        Err(e) => {
            drop(dst);
            let _ = std::fs::remove_file(&dest_path);
            Err(format!("Cannot stage file: {e}"))
        }
    }
}

pub(super) fn stage_paths(
    cfg: &DropStageConfig,
    paths: &[PathBuf],
    max_bytes: u64,
) -> (Vec<String>, Vec<(String, String)>) {
    let (mut staged, mut refused) = (Vec::new(), Vec::new());
    let mut prepared = false;
    for path in paths {
        if cfg.matches_passthrough(path) {
            staged.push(path.to_string_lossy().into_owned());
            continue;
        }
        let name = path.file_name().unwrap_or(path.as_os_str()).to_string_lossy().into_owned();
        let meta = match std::fs::metadata(path) {
            Ok(meta) => meta,
            Err(e) => {
                refused.push((name, format!("Cannot read file: {e}")));
                continue;
            }
        };
        if meta.is_dir() {
            refused.push((name, "Copying folders into this terminal is not supported.".to_owned()));
            continue;
        }
        if !meta.is_file() {
            refused.push((name, "Only regular files can be dropped into this terminal.".to_owned()));
            continue;
        }
        if meta.len() > max_bytes {
            refused.push((name, size_limit_message(max_bytes)));
            continue;
        }
        if !prepared {
            if let Err(e) = ensure_drop_dir(&cfg.drop_dir) {
                refused.push((name, format!("Cannot prepare drop directory: {e}")));
                continue;
            }
            prune_expired_drops(&cfg.drop_dir, SystemTime::now(), DROP_TTL);
            prepared = true;
        }
        match stage_single_file(cfg, path, max_bytes) {
            Ok(guest) => staged.push(guest),
            Err(why) => refused.push((name, why)),
        }
    }
    (staged, refused)
}

pub(super) fn stage_bytes(
    cfg: &DropStageConfig,
    raw_name: &str,
    bytes: &[u8],
    max_bytes: u64,
) -> Result<String, String> {
    if bytes.len() as u64 > max_bytes {
        return Err(size_limit_message(max_bytes));
    }
    ensure_drop_dir(&cfg.drop_dir).map_err(|e| format!("Cannot prepare drop directory: {e}"))?;
    prune_expired_drops(&cfg.drop_dir, SystemTime::now(), DROP_TTL);
    let staged_name = next_staged_filename(raw_name);
    let dest_path = cfg.drop_dir.join(&staged_name);
    let mut dst = create_unique_file(&cfg.drop_dir, &staged_name)
        .map_err(|e| format!("Cannot stage file: {e}"))?;
    if let Err(e) = dst.write_all(bytes) {
        drop(dst);
        let _ = std::fs::remove_file(&dest_path);
        return Err(format!("Cannot stage file: {e}"));
    }
    Ok(cfg.guest_path(&staged_name))
}

pub(super) fn stage_clipboard_image(
    cfg: &DropStageConfig,
    ext: &str,
    bytes: &[u8],
    max_bytes: u64,
) -> Result<String, String> {
    if bytes.len() as u64 > max_bytes {
        return Err(size_limit_message(max_bytes));
    }
    ensure_drop_dir(&cfg.drop_dir).map_err(|e| format!("Cannot prepare drop directory: {e}"))?;
    prune_expired_drops(&cfg.drop_dir, SystemTime::now(), DROP_TTL);
    let safe_ext = if !ext.is_empty() && ext.chars().all(|c| c.is_ascii_alphanumeric()) {
        ext.to_ascii_lowercase()
    } else {
        "png".to_owned()
    };
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let first = format!("paste-{stamp}.{safe_ext}");
    let (staged_name, mut dst) = match create_unique_file(&cfg.drop_dir, &first) {
        Ok(file) => (first, file),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
            let fallback = format!("paste-{stamp}-{seq}.{safe_ext}");
            let file = create_unique_file(&cfg.drop_dir, &fallback)
                .map_err(|err| format!("Cannot stage pasted image: {err}"))?;
            (fallback, file)
        }
        Err(e) => return Err(format!("Cannot stage pasted image: {e}")),
    };
    let dest_path = cfg.drop_dir.join(&staged_name);
    if let Err(e) = dst.write_all(bytes) {
        drop(dst);
        let _ = std::fs::remove_file(&dest_path);
        return Err(format!("Cannot stage pasted image: {e}"));
    }
    Ok(cfg.guest_path(&staged_name))
}

fn validate_paths(paths: impl IntoIterator<Item = impl AsRef<str>>) -> Result<(), &'static str> {
    let mut any = false;
    for path in paths {
        any = true;
        let path = path.as_ref();
        // Even inside shell quotes, a newline becomes Enter in an unbracketed paste.
        if path.is_empty() || path.chars().any(char::is_control) {
            return Err("Paths containing control characters cannot be pasted safely");
        }
    }
    if any { Ok(()) } else { Err("No files were dropped") }
}

pub(super) fn same_machine(paths: &DraggedPaths, target: &str) -> Result<bool, &'static str> {
    validate_paths(&paths.paths)?;
    match paths.on.as_deref() {
        None => Ok(false),
        Some(source) if target.split_once('/').map(|(machine, _)| machine) == Some(source) => Ok(true),
        Some(_) => Err("Drop these files into a terminal on their own machine. Copying from another machine is not supported yet."),
    }
}

pub(super) fn validate_upload(paths: &[PathBuf]) -> Result<(), &'static str> {
    validate_paths(paths.iter().map(|p| p.to_string_lossy()))
}

/// Why this one item can't be copied to another machine; the rest of a drop still goes.
pub(super) fn upload_refusal(path: &std::path::Path) -> Option<&'static str> {
    path.is_dir().then_some("Copying local folders to another machine is not supported yet. Drop the folder into a terminal on this computer instead.")
}

/// Paths as the destination shell reads them, with a trailing space, never Enter.
pub(super) fn quote_paths(paths: impl IntoIterator<Item = String>, target: &str, local_windows: bool) -> Result<String, &'static str> {
    let paths: Vec<_> = paths.into_iter().collect();
    validate_paths(&paths)?;
    // Remote Files and file transfers currently target Unix machines, even from Windows.
    let windows = local_windows && !target.contains('/');
    let quote = |p: String| {
        if p.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+=:@%~".contains(c) || (!windows && c == ',')) {
            return p;
        }
        if windows { format!("'{}'", p.replace('\'', "''")) } else { format!("'{}'", p.replace('\'', "'\\''")) }
    };
    let mut out = paths.into_iter().map(quote).collect::<Vec<_>>().join(" ");
    out.push(' ');
    Ok(out)
}

pub(super) fn unavailable(body: &str) {
    crate::mods::request(crate::mods::Request::OpenOverlay {
        id: crate::mods::new_overlay_id(),
        spec: serde_json::json!({"kind":"toast", "notification":{"title":"File drop unavailable", "body":body, "level":"info"}}),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(on: Option<&str>) -> DraggedPaths {
        DraggedPaths { paths: vec!["/work/中文 O'Brien/notes.txt".into(), "/work/a folder".into()], on: on.map(str::to_owned) }
    }

    #[test]
    fn local_sources_keep_existing_local_or_upload_handling() {
        assert_eq!(same_machine(&paths(None), "t1"), Ok(false));
        assert_eq!(same_machine(&paths(None), "remote/t1"), Ok(false));
    }

    #[test]
    fn remote_paths_are_pasted_only_on_their_source_machine() {
        assert_eq!(same_machine(&paths(Some("remote")), "remote/t1"), Ok(true));
        for target in ["t1", "another/t1", "remote-copy/t1"] {
            assert!(same_machine(&paths(Some("remote")), target).is_err(), "{target}");
        }
    }

    #[test]
    fn dropped_paths_are_typed_as_the_shell_reads_them() {
        let q = |v: &[&str]| quote_paths(v.iter().map(|s| s.to_string()), "t1", false).unwrap();
        assert_eq!(q(&["/tmp/shot.png"]), "/tmp/shot.png ");
        assert_eq!(q(&["/tmp/my shot.png", "/a/b"]), "'/tmp/my shot.png' /a/b ");
        assert_eq!(q(&["/tmp/it's.png"]), "'/tmp/it'\\''s.png' ");
        assert_eq!(q(&["/tmp/a,b.txt"]), "/tmp/a,b.txt ");
    }

    #[test]
    fn remote_paths_use_posix_quoting_from_either_viewer() {
        for local_windows in [false, true] {
            assert_eq!(
                quote_paths(vec!["/remote/O'Brien.png".into()], "remote/t1", local_windows).unwrap(),
                "'/remote/O'\\''Brien.png' ",
            );
        }
    }

    #[test]
    fn powershell_paths_quote_apostrophes_and_commas() {
        let q = |p: &str| quote_paths(vec![p.into()], "t1", true).unwrap();
        assert_eq!(q("C:/Project/O'Brien.png"), "'C:/Project/O''Brien.png' ");
        assert_eq!(q("C:/Project/a,b.txt"), "'C:/Project/a,b.txt' ");
        assert_eq!(q("C:/Project/notes.txt"), "C:/Project/notes.txt ");
        assert_eq!(q("C:\\Project\\a,b.txt"), "'C:\\Project\\a,b.txt' ");
    }

    #[test]
    fn path_pastes_quote_special_names_without_enter_in_either_paste_mode() {
        let files = paths(None);
        for local_windows in [false, true] {
            for target in ["t1", "remote/t1"] {
                let text = quote_paths(files.paths.clone(), target, local_windows).unwrap();
                let apostrophe = if local_windows && target == "t1" { "''" } else { "'\\''" };
                assert_eq!(text, format!("'/work/中文 O{apostrophe}Brien/notes.txt' '/work/a folder' "));
                let mut vt = crate::vt::Vt::new(80, 24);
                for bracketed in [false, true] {
                    if bracketed { vt.write(b"\x1b[?2004h"); }
                    let bytes = vt.paste_bytes(&text);
                    assert!(!bytes.contains(&b'\r') && !bytes.contains(&b'\n'));
                    let expected = if bracketed { format!("\x1b[200~{text}\x1b[201~").into_bytes() } else { text.as_bytes().to_vec() };
                    assert_eq!(bytes, expected);
                }
            }
        }
    }

    #[test]
    fn control_characters_are_rejected_at_the_shared_paste_boundary() {
        for path in ["/work/a\nb", "/work/a\rb", "/work/\x1b[201~", "/work/\tfile", "/work/\x7ffile", ""] {
            let files = DraggedPaths { paths: vec![path.into()], on: None };
            assert!(same_machine(&files, "t1").is_err(), "{path:?}");
            assert!(validate_upload(&[PathBuf::from(path)]).is_err(), "{path:?}");
            for target in ["t1", "remote/t1"] {
                for local_windows in [false, true] {
                    assert!(quote_paths(files.paths.clone(), target, local_windows).is_err(), "{path:?}");
                    assert!(quote_paths(vec!["/work/safe.txt".into(), path.into()], target, local_windows).is_err(), "{path:?}");
                }
            }
        }
        assert!(same_machine(&DraggedPaths { paths: vec![], on: None }, "t1").is_err());
        assert!(quote_paths(vec![], "t1", false).is_err());
        assert!(validate_upload(&[]).is_err());
    }

    #[test]
    fn folder_uploads_are_refused_one_by_one() {
        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
        }
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = Scratch(std::env::temp_dir().join(format!("herdr-paths-{}-{stamp}", std::process::id())));
        std::fs::create_dir(&root.0).unwrap();
        let file = root.0.join("O'Brien 中文.txt");
        std::fs::write(&file, "test").unwrap();
        assert!(validate_upload(&[file.clone(), root.0.clone()]).is_ok());
        assert_eq!(upload_refusal(&file), None);
        let error = upload_refusal(&root.0).unwrap();
        assert!(error.contains("Copying local folders"));
        // Reject only the transfer: local and same-machine remote folder paths still paste.
        assert!(quote_paths(vec![root.0.to_string_lossy().into_owned()], "t1", cfg!(windows)).is_ok());
        assert!(quote_paths(vec!["/remote/a folder".into()], "remote/t1", true).is_ok());
        #[cfg(unix)]
        {
            let link = root.0.join("folder-link");
            std::os::unix::fs::symlink(&root.0, &link).unwrap();
            assert_eq!(upload_refusal(&link), Some(error));
        }
    }

    struct ScratchDir(PathBuf);
    impl ScratchDir {
        fn new(tag: &str) -> Self {
            let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("herdr-{tag}-{}-{stamp}-{seq}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[cfg(not(windows))]
    fn passthrough_respects_component_boundary_and_stages_lookalike_prefix() {
        let root = ScratchDir::new("drop-passthrough");
        let ws = root.0.join("workspace");
        let evil = root.0.join("workspace-evil");
        let drops = root.0.join("drops");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&evil).unwrap();
        let in_ws = ws.join("foo.png");
        let in_evil = evil.join("foo.png");
        std::fs::write(&in_ws, b"ws-bytes").unwrap();
        std::fs::write(&in_evil, b"evil-bytes").unwrap();

        let cfg = DropStageConfig::from_labels(
            Some(drops.to_str().unwrap()),
            Some("/Users/guest/.herdr-drops"),
            Some(ws.to_str().unwrap()),
        )
        .unwrap();

        let (staged, refused) = stage_paths(&cfg, &[in_ws.clone(), in_evil.clone()], MAX_STAGE_BYTES);
        assert!(refused.is_empty(), "{refused:?}");
        assert_eq!(staged.len(), 2);
        assert_eq!(staged[0], in_ws.to_string_lossy());
        assert!(staged[1].starts_with("/Users/guest/.herdr-drops/"), "{}", staged[1]);
        assert!(staged[1].ends_with("-foo.png"), "{}", staged[1]);
        let staged_name = staged[1].strip_prefix("/Users/guest/.herdr-drops/").unwrap();
        assert_eq!(std::fs::read(drops.join(staged_name)).unwrap(), b"evil-bytes");
    }

    #[test]
    #[cfg(not(windows))]
    fn external_chinese_filename_stages_with_exact_bytes_and_guest_remap() {
        let root = ScratchDir::new("drop-chinese");
        let src_dir = root.0.join("desktop");
        let drops = root.0.join("home/.herdr-drops");
        std::fs::create_dir_all(&src_dir).unwrap();
        let src = src_dir.join("企业微信截图_123.png");
        let payload = b"\x89PNG\r\n\x1a\nchinese-drop-payload";
        std::fs::write(&src, payload).unwrap();

        let cfg = DropStageConfig::from_labels(
            Some(drops.to_str().unwrap()),
            Some("/Users/guest/.herdr-drops/"),
            None,
        )
        .unwrap();

        let (staged, refused) = stage_paths(&cfg, std::slice::from_ref(&src), MAX_STAGE_BYTES);
        assert!(refused.is_empty(), "{refused:?}");
        assert_eq!(staged.len(), 1);
        assert!(staged[0].starts_with("/Users/guest/.herdr-drops/"), "{}", staged[0]);
        assert!(staged[0].ends_with("-企业微信截图_123.png"), "{}", staged[0]);
        let staged_name = staged[0].strip_prefix("/Users/guest/.herdr-drops/").unwrap();
        assert_eq!(std::fs::read(drops.join(staged_name)).unwrap(), payload);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&drops).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
    }

    #[test]
    #[cfg(not(windows))]
    fn directories_broken_symlinks_and_oversized_files_are_refused() {
        let root = ScratchDir::new("drop-refuse");
        let folder = root.0.join("some-folder");
        let drops = root.0.join("drops");
        std::fs::create_dir_all(&folder).unwrap();
        let big = root.0.join("big.bin");
        std::fs::write(&big, vec![b'x'; 2048]).unwrap();
        let ok_file = root.0.join("small.txt");
        std::fs::write(&ok_file, b"ok").unwrap();
        let broken_link = root.0.join("broken.png");
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.0.join("missing.png"), &broken_link).unwrap();

        let cfg = DropStageConfig::from_labels(
            Some(drops.to_str().unwrap()),
            Some("/Users/guest/.herdr-drops"),
            None,
        )
        .unwrap();

        let (staged, refused) = stage_paths(&cfg, &[folder.clone(), big.clone(), broken_link, ok_file], 1024);
        assert_eq!(staged.len(), 1);
        assert!(staged[0].ends_with("-small.txt"), "{}", staged[0]);
        assert_eq!(refused.len(), 3, "{refused:?}");
        assert!(refused[0].1.contains("folders"), "{:?}", refused[0]);
        assert!(refused[1].1.contains("limit"), "{:?}", refused[1]);
        assert!(refused[2].1.contains("Cannot read"), "{:?}", refused[2]);
    }

    #[test]
    #[cfg(not(windows))]
    fn ttl_cleanup_removes_expired_files_preserves_fresh_and_skips_subdirs_and_symlinks() {
        let root = ScratchDir::new("drop-ttl");
        let drops = root.0.join("drops");
        let subdir = drops.join("nested");
        std::fs::create_dir_all(&subdir).unwrap();
        let expired = drops.join("old.png");
        let fresh = drops.join("fresh.png");
        let nested_file = subdir.join("keep.png");
        let outside = root.0.join("outside.png");
        std::fs::write(&expired, b"old").unwrap();
        std::fs::write(&fresh, b"fresh").unwrap();
        std::fs::write(&nested_file, b"nested").unwrap();
        std::fs::write(&outside, b"outside").unwrap();
        #[cfg(unix)]
        {
            let link = drops.join("link.png");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
        }

        let modified = std::fs::metadata(&expired).unwrap().modified().unwrap();
        let future = modified + Duration::from_secs(24 * 60 * 60 + 10);
        let fresh_time = future - Duration::from_secs(60);
        std::fs::File::options().write(true).open(&fresh).unwrap().set_modified(fresh_time).unwrap();

        prune_expired_drops(&drops, future, DROP_TTL);
        assert!(!expired.exists());
        assert!(fresh.exists());
        assert!(nested_file.exists());
        assert!(outside.exists());
        #[cfg(unix)]
        assert!(std::fs::symlink_metadata(drops.join("link.png")).is_ok());
    }

    #[test]
    #[cfg(not(windows))]
    fn clipboard_image_staging_writes_png_and_jpeg_and_remaps_to_guest_dir() {
        let root = ScratchDir::new("drop-clip");
        let drops = root.0.join("drops");
        let cfg = DropStageConfig::from_labels(
            Some(drops.to_str().unwrap()),
            Some("/Users/guest/.herdr-drops"),
            None,
        )
        .unwrap();

        let png_guest = stage_clipboard_image(&cfg, "png", b"\x89PNG\r\n\x1a\ndata", MAX_STAGE_BYTES).unwrap();
        let jpg_guest = stage_clipboard_image(&cfg, "jpg", b"\xff\xd8\xffjpeg", MAX_STAGE_BYTES).unwrap();
        assert!(png_guest.starts_with("/Users/guest/.herdr-drops/paste-"), "{png_guest}");
        assert!(png_guest.ends_with(".png"), "{png_guest}");
        assert!(jpg_guest.starts_with("/Users/guest/.herdr-drops/paste-"), "{jpg_guest}");
        assert!(jpg_guest.ends_with(".jpg"), "{jpg_guest}");

        let png_name = png_guest.strip_prefix("/Users/guest/.herdr-drops/").unwrap();
        let jpg_name = jpg_guest.strip_prefix("/Users/guest/.herdr-drops/").unwrap();
        assert_eq!(std::fs::read(drops.join(png_name)).unwrap(), b"\x89PNG\r\n\x1a\ndata");
        assert_eq!(std::fs::read(drops.join(jpg_name)).unwrap(), b"\xff\xd8\xffjpeg");

        assert!(stage_clipboard_image(&cfg, "png", b"0123456789", 4).is_err());
    }

    #[test]
    fn invalid_drop_stage_labels_fail_closed() {
        assert_eq!(DropStageConfig::from_labels(None, Some("/guest"), None), None);
        assert_eq!(DropStageConfig::from_labels(Some("/tmp/drops"), None, None), None);
        assert_eq!(DropStageConfig::from_labels(Some(""), Some("/guest"), None), None);
        assert_eq!(DropStageConfig::from_labels(Some("relative/drops"), Some("/guest"), None), None);
        assert_eq!(DropStageConfig::from_labels(Some("/tmp/drops"), Some("relative/guest"), None), None);
        assert_eq!(DropStageConfig::from_labels(Some("/tmp/../drops"), Some("/guest"), None), None);
        assert_eq!(DropStageConfig::from_labels(Some("/tmp/drops"), Some("/guest/../escape"), None), None);
        assert_eq!(DropStageConfig::from_labels(Some("/tmp/a\nb"), Some("/guest"), None), None);
        assert_eq!(DropStageConfig::from_labels(Some("/tmp/drops"), Some("/guest\nb"), None), None);
        assert_eq!(DropStageConfig::from_labels(Some("/"), Some("/guest"), None), None);
        assert_eq!(DropStageConfig::from_labels(Some("/tmp/drops"), Some("/"), None), None);

        let cfg = DropStageConfig::from_labels(
            Some("/tmp/drops"),
            Some("/Users/guest/.herdr-drops"),
            Some("relative/passthrough"),
        )
        .unwrap();
        assert_eq!(cfg.drop_passthrough, None);
    }

    #[test]
    #[cfg(not(windows))]
    fn symlinks_escaping_passthrough_and_symlinked_drop_dir_are_handled_safely() {
        let root = ScratchDir::new("drop-symlink");
        let ws = root.0.join("workspace");
        let outside = root.0.join("desktop");
        let drops = root.0.join("drops");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let outside_img = outside.join("pic.png");
        std::fs::write(&outside_img, b"outside-pic").unwrap();
        let escape_link = ws.join("escape.png");
        let dir_link = outside.join("dir-link");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_img, &escape_link).unwrap();
            std::os::unix::fs::symlink(&outside, &dir_link).unwrap();
        }

        let cfg = DropStageConfig::from_labels(
            Some(drops.to_str().unwrap()),
            Some("/Users/guest/.herdr-drops"),
            Some(ws.to_str().unwrap()),
        )
        .unwrap();

        let (staged, refused) = stage_paths(&cfg, &[escape_link, dir_link], MAX_STAGE_BYTES);
        assert_eq!(staged.len(), 1, "{staged:?}");
        assert!(staged[0].starts_with("/Users/guest/.herdr-drops/"), "{}", staged[0]);
        let name = staged[0].strip_prefix("/Users/guest/.herdr-drops/").unwrap();
        assert_eq!(std::fs::read(drops.join(name)).unwrap(), b"outside-pic");
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].1.contains("folders"), "{:?}", refused[0]);

        let bytes_guest = stage_bytes(&cfg, "Screenshot/1.png", b"\x89PNG\r\n\x1a\nshot", MAX_STAGE_BYTES).unwrap();
        assert!(bytes_guest.starts_with("/Users/guest/.herdr-drops/"), "{bytes_guest}");
        assert!(bytes_guest.ends_with("-Screenshot_1.png"), "{bytes_guest}");

        #[cfg(unix)]
        {
            let link_drops = root.0.join("link-drops");
            std::os::unix::fs::symlink(&outside, &link_drops).unwrap();
            let bad_cfg = DropStageConfig::from_labels(
                Some(link_drops.to_str().unwrap()),
                Some("/Users/guest/.herdr-drops"),
                None,
            )
            .unwrap();
            assert!(stage_clipboard_image(&bad_cfg, "png", b"data", MAX_STAGE_BYTES).is_err());
        }
    }

    #[test]
    fn for_terminal_reads_local_labels_and_ignores_remote_terminals() {
        std::thread::spawn(|| {
            crate::mods::publish_terminals(serde_json::json!([
                {
                    "address": "t55",
                    "labels": {
                        "herdr.drop_dir": "/tmp/p2-drops",
                        "herdr.drop_guest_dir": "/Users/guest/.herdr-drops",
                        "herdr.drop_passthrough": "/Users/guest/workspace"
                    }
                },
                {
                    "address": "remote/t55",
                    "labels": {
                        "herdr.drop_dir": "/tmp/p2-drops",
                        "herdr.drop_guest_dir": "/Users/guest/.herdr-drops"
                    }
                }
            ]));
            let local = DropStageConfig::for_terminal("t55").unwrap();
            assert_eq!(local.drop_dir, PathBuf::from("/tmp/p2-drops"));
            assert_eq!(local.drop_guest_dir, "/Users/guest/.herdr-drops");
            assert_eq!(local.drop_passthrough, Some(PathBuf::from("/Users/guest/workspace")));
            assert_eq!(DropStageConfig::for_terminal("remote/t55"), None);
            assert_eq!(DropStageConfig::for_terminal("t99"), None);
        })
        .join()
        .unwrap();
    }
}
