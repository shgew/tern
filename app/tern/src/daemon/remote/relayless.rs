//! The hosts that use no relay, kept beside `known_hosts` ([`beside`]): the
//! client never dials or warms the relay for one.
//!
//! A host is marked by a pairing link saying `relay=none` or by an
//! acceptance saying its service is linked to none, and unmarked by an
//! acceptance saying it is linked to one or a link without the field. The
//! file holds an endpoint id per line and is never trimmed. It is read on
//! each look, so what another process wrote counts at once, and replaced
//! whole on each change (a temporary file renamed over it) under a lock
//! beside it. A missing file marks no host; one that exists and cannot be
//! read marks every host, so that a mark is never lost to an error.

use std::{
	fmt::Write as _,
	fs, io,
	path::{Path, PathBuf},
};

use stencil_net::NodeId;

/// The file's name, in `known_hosts`'s directory.
const FILE: &str = "relayless_hosts";

/// The file that goes with the `known_hosts` at `known_hosts`.
pub(super) fn beside(known_hosts: &Path) -> PathBuf {
	known_hosts.with_file_name(FILE)
}

/// Whether `file` marks host `id`.
pub(super) fn marked(file: &Path, id: NodeId) -> bool {
	any(file, |marked| marked == id)
}

/// Whether `file` marks the host whose key has `fingerprint`.
pub(super) fn marked_key(file: &Path, fingerprint: &str) -> bool {
	any(file, |marked| marked.fingerprint() == fingerprint)
}

/// Whether `file` marks a host `wanted` accepts.
fn any(file: &Path, wanted: impl Fn(NodeId) -> bool) -> bool {
	match read(file) {
		Ok(ids) => ids.into_iter().any(wanted),
		Err(error) => {
			tracing::warn!(path = %file.display(), %error, "cannot read the hosts without a relay");
			true
		},
	}
}

/// Marks host `id` in `file` (`relayless`), or unmarks it. Writes nothing
/// when the file says so already; a failure is logged. Blocks.
pub(super) fn set(file: &Path, id: NodeId, relayless: bool) {
	if read(file).is_ok_and(|ids| ids.contains(&id) == relayless) {
		return;
	}
	change(file, |ids| {
		ids.retain(|&marked| marked != id);
		if relayless {
			ids.push(id);
		}
	});
	// The relay client may not be wanted any more, or be wanted again.
	super::relay::settings_changed();
}

/// Takes what the host `id` said of its relay on accepting a login: linked
/// to one or not; a host too old to say leaves the mark as it is. Blocks.
pub(super) fn heard(file: &Path, id: NodeId, linked: Option<bool>) {
	if let Some(linked) = linked {
		set(file, id, !linked);
	}
}

/// Unmarks the host whose key has `fingerprint`: forgetting a host forgets
/// this of it too. Blocks.
pub(super) fn forget(file: &Path, fingerprint: &str) {
	let theirs = |id: &NodeId| id.fingerprint() == fingerprint;
	if !read(file).is_ok_and(|ids| ids.iter().any(theirs)) {
		return;
	}
	change(file, |ids| ids.retain(|id| !theirs(id)));
	super::relay::settings_changed();
}

/// Moves the mark of host `old` in `file` to `new`, its new key. Blocks.
pub(super) fn rekey(file: &Path, old: NodeId, new: NodeId) {
	if !read(file).is_ok_and(|ids| ids.contains(&old)) {
		return;
	}
	change(file, |ids| {
		ids.retain(|&marked| marked != old && marked != new);
		ids.push(new);
	});
}

/// Rewrites `file` with what `edit` makes of its ids, under its lock. A file
/// that cannot be read is left alone.
fn change(file: &Path, edit: impl FnOnce(&mut Vec<NodeId>)) {
	let changed = (|| {
		if let Some(dir) = file.parent() {
			fs::create_dir_all(dir)?;
		}
		let lock = fs::OpenOptions::new()
			.create(true)
			.append(true)
			.open(file.with_extension("lock"))?;
		lock.lock()?;
		let mut ids = read(file)?;
		edit(&mut ids);
		let mut text = String::new();
		for id in ids {
			let _ = writeln!(text, "{id}");
		}
		// The lock keeps other writers out: one temporary name does.
		let tmp = file.with_extension("tmp");
		fs::write(&tmp, text)?;
		fs::rename(&tmp, file)
	})();
	if let Err(error) = changed {
		tracing::warn!(path = %file.display(), %error, "cannot save the hosts without a relay");
	}
}

/// The ids in `file`, none when it is missing. A line that is no id is
/// skipped.
fn read(file: &Path) -> io::Result<Vec<NodeId>> {
	match fs::read_to_string(file) {
		Ok(text) => Ok(text
			.lines()
			.filter_map(|line| line.trim().parse().ok())
			.collect()),
		Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
		Err(error) => Err(error),
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Host `n`'s endpoint id.
	fn host(n: u8) -> NodeId {
		NodeId::from_seed(&[n; 32])
	}

	/// Marks outlive the process that wrote them, none goes however many
	/// there are, and one moves with its host's new key.
	#[test]
	fn a_host_too_old_to_say_leaves_its_mark_alone() {
		let dir = tempfile::tempdir().expect("tmp");
		let file = dir.path().join(FILE);
		heard(&file, host(1), None);
		assert!(!marked(&file, host(1)));
		heard(&file, host(1), Some(false));
		heard(&file, host(1), None);
		assert!(marked(&file, host(1)));
		heard(&file, host(1), Some(true));
		assert!(!marked(&file, host(1)));
		set(&file, host(2), true);
		forget(&file, &host(2).fingerprint());
		assert!(!marked(&file, host(2)), "forgotten with the host");
	}

	#[test]
	fn marks_persist_are_never_trimmed_and_move_with_a_new_key() {
		let dir = tempfile::tempdir().expect("tmp");
		let file = beside(&dir.path().join("known_hosts"));
		assert!(!marked(&file, host(0)), "a missing file marks no host");
		for n in 0..=200 {
			set(&file, host(n), true);
		}
		set(&file, host(1), false);
		assert!(marked(&file, host(0)) && marked(&file, host(200)));
		assert!(!marked(&file, host(1)));
		assert!(marked_key(&file, &host(0).fingerprint()));
		let new = NodeId::from_seed(&[201; 32]);
		rekey(&file, host(0), new);
		assert!(marked(&file, new) && !marked(&file, host(0)));
		assert_eq!(read(&file).expect("reads").len(), 200);
	}

	#[test]
	fn marks_that_cannot_be_read_mark_every_host() {
		let dir = tempfile::tempdir().expect("tmp");
		let file = beside(&dir.path().join("known_hosts"));
		// A directory where the file goes: it exists and reading it fails,
		// whoever runs the test.
		fs::create_dir(&file).expect("dir");
		assert!(marked(&file, host(0)));
		set(&file, host(0), false);
		assert!(marked(&file, host(0)));
	}
}
