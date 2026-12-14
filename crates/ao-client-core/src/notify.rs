//! Notification policy: when an inbound event deserves a system notification.
//!
//! This lives in the core, not in a shell, because every shell has to answer the
//! same three questions the same way — and because the answer is a decision, not
//! a rendering. Pure data and pure functions: no clock, no OS, no threads.
//!
//! Two rules decide a toast:
//!
//! * a focused window means the user is already looking at the conversation;
//! * a muted conversation is muted on this device (the surface stores mute in its
//!   local preferences and pushes it into the shell), and a first pass after
//!   launch is catch-up — it drains the backlog that arrived while the app was
//!   closed, and toasting that backlog is the 「12 notifications at launch」
//!   behaviour users mute apps for.

use crate::host::Key32;

/// The name the surface shows at rest. It is also the window title at zero
/// unread, so it is spelled once and asserted by a test.
pub const SURFACE_NAME: &str = "aoao";

/// Local, per-device notification preferences.
///
/// Nothing here is published, signed or stored by the core: mute is a local
/// display preference and belongs to the surface that owns the mute switch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotificationPrefs {
    muted_rooms: std::collections::HashSet<Key32>,
}

impl NotificationPrefs {
    /// Preferences with the given muted rooms.
    pub fn new(muted_rooms: impl IntoIterator<Item = Key32>) -> Self {
        Self {
            muted_rooms: muted_rooms.into_iter().collect(),
        }
    }

    /// Whether this conversation is muted.
    ///
    /// Direct conversations are never muted: the surface offers mute on rooms
    /// only, and a one-to-one chat has no list entry to switch off.
    pub fn is_muted(&self, room: Option<&Key32>) -> bool {
        room.is_some_and(|id| self.muted_rooms.contains(id))
    }

    /// How many rooms are muted (diagnostics and tests).
    pub fn muted_rooms(&self) -> usize {
        self.muted_rooms.len()
    }
}

/// Should one inbound message raise a system notification?
///
/// `focused` — the chat window is in front of the user;
/// `muted` — the conversation is muted on this device;
/// `catch_up` — the first maintenance pass after launch (see the module docs).
pub fn decide_notify(focused: bool, muted: bool, catch_up: bool) -> bool {
    !focused && !muted && !catch_up
}

/// Window title for a taskbar that has no badge to draw: `aoao` at zero,
/// `(N) aoao` while something is unread.
///
/// A shell that can draw an overlay badge keeps the plain title; this is the
/// fallback, spelled here so the exact string is a tested fact.
pub fn unread_title(count: u64) -> String {
    if count == 0 {
        SURFACE_NAME.to_string()
    } else {
        format!("({count}) {SURFACE_NAME}")
    }
}

/// Notification-area tooltip: unchanged at zero, the count otherwise.
pub fn unread_tooltip(count: u64) -> String {
    if count == 0 {
        SURFACE_NAME.to_string()
    } else {
        format!("{SURFACE_NAME} — {count} 条未读")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The full truth table of the decision: focused/unfocused × muted/unmuted ×
    /// catch-up/steady state. Only 「unfocused, unmuted, steady state」 toasts.
    #[test]
    fn a_notification_fires_only_for_unfocused_unmuted_steady_state_mail() {
        let room = [7u8; 32];
        let prefs = NotificationPrefs::new([room]);

        for focused in [false, true] {
            for catch_up in [false, true] {
                for muted in [false, true] {
                    let expected = !focused && !muted && !catch_up;
                    assert_eq!(
                        decide_notify(focused, muted, catch_up),
                        expected,
                        "focused={focused} muted={muted} catch_up={catch_up}"
                    );
                }
            }
        }

        // The same table, driven from the conversation rather than a flag: a
        // muted room is muted, a room that is not in the set is not, and a
        // direct conversation is never muted.
        assert!(prefs.is_muted(Some(&room)));
        assert!(!prefs.is_muted(Some(&[8u8; 32])));
        assert!(!prefs.is_muted(None));
        assert_eq!(prefs.muted_rooms(), 1);

        // The muted room is the only case the flag table above cannot express
        // on its own: unfocused and steady, still no toast.
        assert!(!decide_notify(false, prefs.is_muted(Some(&room)), false));
    }

    #[test]
    fn a_catch_up_pass_never_toasts_even_without_focus_or_mute() {
        assert!(!decide_notify(false, false, true));
        // …and a focused window never toasts either, so the two suppressions
        // are independent.
        assert!(!decide_notify(true, false, false));
        assert!(decide_notify(false, false, false));
    }

    #[test]
    fn unread_counts_drive_the_title_and_the_trays_tooltip() {
        assert_eq!(unread_title(0), "aoao");
        assert_eq!(unread_title(1), "(1) aoao");
        assert_eq!(unread_title(128), "(128) aoao");
        assert_eq!(unread_tooltip(0), "aoao");
        assert_eq!(unread_tooltip(3), "aoao — 3 条未读");
    }
}
