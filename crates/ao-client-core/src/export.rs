//! Human-readable transcript export: one room as a Markdown or plain-text file.
//!
//! This lives in the core for the same reason [`crate::notify`] does: what a
//! history entry *says* — a system line, a quote, an attachment placeholder,
//! a message this device cannot open — is a decision every shell has to make
//! the same way, and it is a decision, not a rendering. Pure data and pure
//! functions: no clock (the caller passes the export time and its UTC offset),
//! no filesystem (the caller writes the returned string).
//!
//! The raw JSON export is not built here: it dumps wire rows (`writer`, `seq`,
//! `kind`, `raw`) and has no display form.

/// What one un-openable entry says. Sealed history (§8) needs the MLS group of
/// its epoch; a device that joined later, or lost its provider state, can hold
/// the row and still not read it. The entry stays in the document — a silently
/// shorter transcript would misrepresent the room.
pub const UNREADABLE: &str = "[无法解密的历史消息]";

/// Name of a room nobody named (§6.1 misc key 2 is optional).
pub const UNNAMED_ROOM: &str = "群聊";
/// Author fallback for ourselves and for a member without a profile name.
pub const ME_FALLBACK: &str = "我";
pub const MEMBER_FALLBACK: &str = "成员";
/// Author of a row whose author cannot be attributed (an un-openable entry).
pub const UNKNOWN_AUTHOR: &str = "未知";
/// Author of the room-log events that are not messages.
pub const SYSTEM_AUTHOR: &str = "系统";

/// The room-log events that are not chat, spelled as the transcript spells
/// them (kind 3, 8, 9, 24 — a profile announcement and a commit are protocol
/// bookkeeping, not history a reader wants).
pub const EVENT_SETTINGS: &str = "房间设置已更新";
pub const EVENT_JOIN_APPROVED: &str = "加入申请已通过";
pub const EVENT_JOIN_REJECTED: &str = "加入申请被拒绝";
pub const EVENT_DEVICE_ADDED: &str = "有新设备加入房间";

/// The two readable formats. `json` is the raw wire dump and is not one of
/// them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Markdown,
    Text,
}

impl ExportFormat {
    /// Parse the IPC string. `None` for anything unknown, including `json`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "markdown" | "md" => Some(Self::Markdown),
            "txt" | "text" | "plain" => Some(Self::Text),
            _ => None,
        }
    }

    /// File extension without the dot.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::Text => "txt",
        }
    }
}

/// A media object behind a message, reduced to the two facts a reader needs.
/// The object hash is deliberately not here: it is opaque, and a transcript is
/// for people.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportAttachment {
    pub mime: String,
    pub size: u64,
}

/// The message a reply answers (§5.2 key 4), as far as this device can resolve
/// it. `available: false` means the row is absent from this log — the reply is
/// still readable, its quote block just says the original is gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportQuote {
    pub author: String,
    pub text: String,
    /// The quoted body carries media, so an empty `text` is not an empty quote.
    pub has_media: bool,
    pub available: bool,
}

/// What one entry contributes to the document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportBody {
    /// A chat message (kind 0).
    Message {
        text: String,
        quote: Option<ExportQuote>,
        attachment: Option<ExportAttachment>,
        /// Original author's name on a forwarded copy (§5.2 key 3).
        forwarded_from: Option<String>,
    },
    /// A room-log event, already spelled out.
    Event(String),
    /// A sealed body this device cannot open; rendered as [`UNREADABLE`].
    Unreadable,
}

/// One entry of the document, in whatever order the log handed it over. The
/// document sorts by `sent_at` — that is the author's clock and the order a
/// reader expects, where `seq` is per device and cannot interleave two senders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportRow {
    pub author: String,
    pub sent_at: u64,
    pub body: ExportBody,
}

/// One room's history, ready to render.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportDoc {
    /// The room's shared name (§6.1 misc key 2), empty when unnamed.
    pub room_name: String,
    /// Local Unix seconds of the export, for the header and the file name.
    pub exported_at: u64,
    /// Minutes east of UTC the reader's clock uses (Beijing = 480). Passed in
    /// rather than read from the environment: the core has no clock and no
    /// timezone, and the shell already knows the user's offset.
    pub tz_offset_minutes: i32,
    pub rows: Vec<ExportRow>,
}

impl ExportDoc {
    /// Entries whose sealed body could not be opened.
    pub fn undecrypted(&self) -> usize {
        self.rows
            .iter()
            .filter(|row| matches!(row.body, ExportBody::Unreadable))
            .count()
    }

    /// Render the document. Ends with exactly one newline.
    pub fn render(&self, format: ExportFormat) -> String {
        match format {
            ExportFormat::Markdown => self.markdown(),
            ExportFormat::Text => self.text(),
        }
    }

    /// `<房间名>-<YYYY-MM-DD>.<ext>`. The room name is peer-supplied text, so
    /// characters a filesystem refuses are folded to `_` first.
    pub fn file_name(&self, format: ExportFormat) -> String {
        format!(
            "{}-{}.{}",
            file_component(&self.room_name),
            day_stamp(self.exported_at, self.tz_offset_minutes),
            format.extension()
        )
    }

    /// Rows in `sent_at` order. Stable: entries written in the same second keep
    /// the log's order, which is the causal order the transcript uses.
    fn ordered(&self) -> Vec<&ExportRow> {
        let mut rows: Vec<&ExportRow> = self.rows.iter().collect();
        rows.sort_by_key(|row| row.sent_at);
        rows
    }

    fn title(&self) -> String {
        let name = self.room_name.trim();
        if name.is_empty() {
            UNNAMED_ROOM.to_string()
        } else {
            name.to_string()
        }
    }

    /// `导出时间：…` plus the entry count, and the undecryptable count when it
    /// is not zero — a reader must be able to tell a short history from a
    /// history that could not be opened.
    fn summary(&self) -> String {
        let mut out = format!(
            "导出时间：{}\n共 {} 条消息",
            stamp(self.exported_at, self.tz_offset_minutes),
            self.rows.len()
        );
        let unreadable = self.undecrypted();
        if unreadable > 0 {
            out.push_str(&format!("（其中 {unreadable} 条无法解密）"));
        }
        out
    }

    fn markdown(&self) -> String {
        let mut blocks = Vec::with_capacity(self.rows.len());
        for row in self.ordered() {
            let mut block = format!(
                "**{}** {}",
                row.author,
                stamp(row.sent_at, self.tz_offset_minutes)
            );
            for line in body_lines(&row.body, true) {
                block.push('\n');
                block.push_str(&line);
            }
            blocks.push(block);
        }
        let mut out = format!("# {}\n\n{}\n", self.title(), self.summary());
        if !blocks.is_empty() {
            out.push('\n');
            out.push_str(&blocks.join("\n\n"));
            out.push('\n');
        }
        out
    }

    fn text(&self) -> String {
        let mut blocks = Vec::with_capacity(self.rows.len());
        for row in self.ordered() {
            let mut block = format!(
                "{} {}",
                row.author,
                stamp(row.sent_at, self.tz_offset_minutes)
            );
            for line in body_lines(&row.body, false) {
                block.push('\n');
                block.push_str(&line);
            }
            blocks.push(block);
        }
        let mut out = format!("{}\n{}\n", self.title(), self.summary());
        if !blocks.is_empty() {
            out.push('\n');
            out.push_str(&blocks.join("\n\n"));
            out.push('\n');
        }
        out
    }
}

/// Body lines of one entry. Markdown quotes become blockquotes; plain text
/// indents them, which is the only decoration a `txt` keeps.
fn body_lines(body: &ExportBody, markdown: bool) -> Vec<String> {
    match body {
        ExportBody::Event(event) => vec![event.clone()],
        ExportBody::Unreadable => vec![UNREADABLE.to_string()],
        ExportBody::Message {
            text,
            quote,
            attachment,
            forwarded_from,
        } => {
            let mut lines = Vec::new();
            if let Some(from) = forwarded_from {
                lines.push(if markdown {
                    format!("*转发自 {from}*")
                } else {
                    format!("  转发自 {from}")
                });
            }
            if let Some(quote) = quote {
                lines.push(quote_line(quote, markdown));
            }
            if !text.is_empty() {
                lines.extend(text.lines().map(str::to_string));
            }
            if let Some(attachment) = attachment {
                lines.push(format!(
                    "[附件：{}，{}]",
                    attachment.mime,
                    size_label(attachment.size)
                ));
            }
            lines
        }
    }
}

/// One quoted line: a blockquote in Markdown, an indented 「回复 …」 in plain
/// text. The quote is one line — a reader is looking at the reply, not at the
/// original.
fn quote_line(quote: &ExportQuote, markdown: bool) -> String {
    let mark = if markdown { "> " } else { "  回复 " };
    if !quote.available {
        return if markdown {
            "> 原消息不可用".to_string()
        } else {
            "  原消息不可用".to_string()
        };
    }
    let body = if quote.text.is_empty() {
        if quote.has_media {
            "（图片或附件）"
        } else {
            "（空消息）"
        }
    } else {
        quote.text.lines().next().unwrap_or_default()
    };
    format!("{mark}{}：{body}", quote.author)
}

/// `1.5 KB`, `12 B`, `3.2 MB` — a size a reader can judge, not a byte count
/// they have to convert.
fn size_label(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// A room name reduced to something a path can hold on every platform.
fn file_component(name: &str) -> String {
    const MAX_CHARS: usize = 48;
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    // Windows refuses names ending in a dot or a space, and a name that is
    // nothing but punctuation has no business being a file name.
    let trimmed = cleaned.trim().trim_end_matches('.').trim_end_matches(' ');
    let bounded: String = trimmed.chars().take(MAX_CHARS).collect();
    if bounded.trim().is_empty() {
        UNNAMED_ROOM.to_string()
    } else {
        bounded
    }
}

/// `2026-12-11 14:03` on the reader's clock.
fn stamp(secs: u64, tz_offset_minutes: i32) -> String {
    let shifted = secs as i64 + i64::from(tz_offset_minutes) * 60;
    let rest = shifted.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(shifted.div_euclid(86_400));
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}",
        rest / 3600,
        (rest % 3600) / 60
    )
}

/// `2026-12-11` on the reader's clock.
fn day_stamp(secs: u64, tz_offset_minutes: i32) -> String {
    let shifted = secs as i64 + i64::from(tz_offset_minutes) * 60;
    let (year, month, day) = civil_from_days(shifted.div_euclid(86_400));
    format!("{year:04}-{month:02}-{day:02}")
}

/// Days since 1970-01-01 → (year, month, day), proleptic Gregorian.
/// Howard Hinnant's `civil_from_days`: no table, no dependency, correct before
/// 1970 as well (a device clock can be wrong in either direction).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (if month <= 2 { y + 1 } else { y }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Long enough to look like a hash if a message ever leaked one.
    fn has_hex_run(text: &str) -> bool {
        let mut run = 0usize;
        for c in text.chars() {
            if c.is_ascii_hexdigit() {
                run += 1;
                if run >= 16 {
                    return true;
                }
            } else {
                run = 0;
            }
        }
        false
    }

    /// A block head ends with `YYYY-MM-DD HH:MM`; body text never does, so this
    /// reads the printed page instead of trusting our own fields.
    fn head_time(line: &str) -> Option<&str> {
        const STAMP_LEN: usize = 16;
        let split = line.len().checked_sub(STAMP_LEN)?;
        // A line ending in a multi-byte character of its own (an attachment
        // placeholder, say) has no 16-byte tail to read.
        if !line.is_char_boundary(split) {
            return None;
        }
        let (head, stamp) = line.split_at(split);
        let b = stamp.as_bytes();
        let shaped = b[4] == b'-'
            && b[7] == b'-'
            && b[10] == b' '
            && b[13] == b':'
            && stamp[..4].chars().all(|c| c.is_ascii_digit())
            && stamp[5..7].chars().all(|c| c.is_ascii_digit())
            && stamp[8..10].chars().all(|c| c.is_ascii_digit())
            && stamp[11..13].chars().all(|c| c.is_ascii_digit())
            && stamp[14..].chars().all(|c| c.is_ascii_digit());
        let named = !head.trim().is_empty();
        (shaped && named).then_some(stamp)
    }

    /// `rows` blocks, in the order the document printed them. The header's own
    /// `导出时间：…` line also ends in a timestamp, so it is skipped by name.
    fn block_heads(doc: &str) -> Vec<&str> {
        doc.lines()
            .filter(|line| !line.starts_with("导出时间"))
            .filter(|line| head_time(line).is_some())
            .collect()
    }

    /// The timestamps in printed order.
    fn printed_times(doc: &str) -> Vec<String> {
        block_heads(doc)
            .iter()
            .filter_map(|line| head_time(line).map(str::to_string))
            .collect()
    }

    /// The room from the acceptance criteria: 50 entries, system rows, replies,
    /// a media placeholder, an un-openable body — and shuffled input order, so
    /// "sorted by `sent_at`" is actually exercised.
    fn fifty_entries() -> ExportDoc {
        let mut rows = Vec::new();
        let base = 1_796_968_800u64; // 2026-12-11 06:00:00Z
                                     // 44 plain messages, newest first in the input.
        for i in (0..44).rev() {
            rows.push(ExportRow {
                author: if i % 3 == 0 { "张三" } else { "李四" }.to_string(),
                sent_at: base + i * 60,
                body: ExportBody::Message {
                    text: format!("第 {i} 条消息"),
                    quote: None,
                    attachment: None,
                    forwarded_from: None,
                },
            });
        }
        // A reply that resolves, and a reply whose original is gone.
        rows.push(ExportRow {
            author: "张三".into(),
            sent_at: base + 44 * 60,
            body: ExportBody::Message {
                text: "同意".into(),
                quote: Some(ExportQuote {
                    author: "李四".into(),
                    text: "周末去徒步吗".into(),
                    has_media: false,
                    available: true,
                }),
                attachment: None,
                forwarded_from: None,
            },
        });
        rows.push(ExportRow {
            author: "李四".into(),
            sent_at: base + 45 * 60,
            body: ExportBody::Message {
                text: "回一句找不到的".into(),
                quote: Some(ExportQuote {
                    author: String::new(),
                    text: String::new(),
                    has_media: false,
                    available: false,
                }),
                attachment: None,
                forwarded_from: None,
            },
        });
        // A media-only message, a forwarded copy.
        rows.push(ExportRow {
            author: "张三".into(),
            sent_at: base + 46 * 60,
            body: ExportBody::Message {
                text: String::new(),
                quote: None,
                attachment: Some(ExportAttachment {
                    mime: "image/png".into(),
                    size: 1536,
                }),
                forwarded_from: None,
            },
        });
        rows.push(ExportRow {
            author: "李四".into(),
            sent_at: base + 47 * 60,
            body: ExportBody::Message {
                text: "转过来的话".into(),
                quote: None,
                attachment: None,
                forwarded_from: Some("王五".into()),
            },
        });
        // One room-settings row and one entry no one can open.
        rows.push(ExportRow {
            author: SYSTEM_AUTHOR.into(),
            sent_at: base + 48 * 60,
            body: ExportBody::Event(EVENT_SETTINGS.into()),
        });
        rows.push(ExportRow {
            author: UNKNOWN_AUTHOR.into(),
            sent_at: base + 49 * 60,
            body: ExportBody::Unreadable,
        });
        assert_eq!(rows.len(), 50);
        ExportDoc {
            room_name: "项目讨论".into(),
            exported_at: base + 3_600,
            tz_offset_minutes: 480,
            rows,
        }
    }

    #[test]
    fn fifty_entries_render_one_block_each_in_time_order_without_hex() {
        let doc = fifty_entries();
        let md = doc.render(ExportFormat::Markdown);

        // Header says what the file holds, including the one body we could not
        // open: a reader must not mistake a short history for a complete one.
        assert!(md.starts_with("# 项目讨论\n"), "{md}");
        assert!(md.contains("共 50 条消息（其中 1 条无法解密）"), "{md}");

        // One block per entry, and every block a name plus a timestamp.
        assert_eq!(block_heads(&md).len(), 50);
        assert_eq!(doc.undecrypted(), 1);

        // Time order is the document's own order, read back from the page.
        let times = printed_times(&md);
        assert_eq!(times.len(), 50);
        let mut sorted = times.clone();
        sorted.sort();
        assert_eq!(times, sorted, "entries are not in sent_at order");

        // Nothing machine-only reaches the page: no hex run, no address, no
        // object hash.
        assert!(!has_hex_run(&md), "the document must not carry hex");
        assert!(!md.contains("ao1"), "the document must not carry addresses");

        // A reply is a blockquote, a missing original says so, and media is a
        // placeholder a reader can understand.
        assert!(md.contains("> 李四：周末去徒步吗"), "{md}");
        assert!(md.contains("> 原消息不可用"), "{md}");
        assert!(md.contains("[附件：image/png，1.5 KB]"), "{md}");
        assert!(md.contains("*转发自 王五*"), "{md}");

        // The un-openable entry is named, not dropped, and it keeps its place.
        assert!(md.contains(UNREADABLE), "{md}");
        assert!(md.contains("房间设置已更新"), "{md}");
    }

    #[test]
    fn plain_text_carries_the_same_entries_without_markup() {
        let doc = fifty_entries();
        let txt = doc.render(ExportFormat::Text);

        assert!(txt.starts_with("项目讨论\n"), "{txt}");
        assert!(txt.contains("共 50 条消息（其中 1 条无法解密）"), "{txt}");
        assert_eq!(block_heads(&txt).len(), 50);
        assert!(!txt.contains("**"), "txt keeps no emphasis");
        assert!(!txt.contains("##"), "txt keeps no headings");
        assert!(!txt.contains("> "), "txt keeps no blockquote marks");
        assert!(!has_hex_run(&txt));

        // The same content, in the same order, in plain lines. Chinese survives
        // whatever editor opens the file: it is UTF-8 text end to end.
        let times = printed_times(&txt);
        let mut sorted = times.clone();
        sorted.sort();
        assert_eq!(times, sorted);
        assert!(txt.contains("第 43 条消息"));
        assert!(txt.contains("  回复 李四：周末去徒步吗"), "{txt}");
        assert!(txt.contains("[附件：image/png，1.5 KB]"), "{txt}");
        assert!(txt.contains(UNREADABLE));

        // One blank line between blocks, one between the header and the first.
        let blank_lines = txt.lines().filter(|line| line.is_empty()).count();
        assert_eq!(blank_lines, 50, "{txt}");
    }

    #[test]
    fn file_names_are_safe_dated_and_never_empty() {
        let mut doc = fifty_entries();
        assert_eq!(
            doc.file_name(ExportFormat::Markdown),
            "项目讨论-2026-12-11.md"
        );
        assert_eq!(doc.file_name(ExportFormat::Text), "项目讨论-2026-12-11.txt");

        // Peer-supplied text can carry path separators and dots Windows refuses.
        doc.room_name = "a/b: c*d? \"e\"|f\\g".into();
        let name = doc.file_name(ExportFormat::Markdown);
        assert_eq!(name, "a_b_ c_d_ _e__f_g-2026-12-11.md");

        // An unnamed room still exports, under the transcript's own label.
        doc.room_name = "   ".into();
        assert_eq!(doc.file_name(ExportFormat::Text), "群聊-2026-12-11.txt");

        // Long names are bounded so the path stays usable.
        doc.room_name = "长".repeat(200);
        let name = doc.file_name(ExportFormat::Markdown);
        assert_eq!(name, format!("{}-2026-12-11.md", "长".repeat(48)));
    }

    #[test]
    fn a_wall_clock_stamp_follows_the_callers_offset() {
        // 2026-12-11T06:03:20Z: 14:03 in Beijing, 06:03 in UTC.
        let secs = 1_796_969_000;
        assert_eq!(stamp(secs, 480), "2026-12-11 14:03");
        assert_eq!(stamp(secs, 0), "2026-12-11 06:03");
        // The day rolls over with the offset, not with the file's name.
        assert_eq!(stamp(secs, 720), "2026-12-11 18:03");
        assert_eq!(day_stamp(secs, 480), "2026-12-11");
        // A wrong clock in either direction still prints a sane date.
        assert_eq!(stamp(0, 0), "1970-01-01 00:00");
        assert_eq!(stamp(59, 0), "1970-01-01 00:00");
        assert_eq!(stamp(86_399, 0), "1970-01-01 23:59");
        assert_eq!(stamp(86_400, 0), "1970-01-02 00:00");
    }

    #[test]
    fn formats_parse_from_the_ipc_string() {
        assert_eq!(
            ExportFormat::parse("markdown"),
            Some(ExportFormat::Markdown)
        );
        assert_eq!(ExportFormat::parse(" md "), Some(ExportFormat::Markdown));
        assert_eq!(ExportFormat::parse("TXT"), Some(ExportFormat::Text));
        assert_eq!(ExportFormat::parse("text"), Some(ExportFormat::Text));
        // `json` is the raw wire dump, built by the shell from the rows — it has
        // no transcript form here.
        assert_eq!(ExportFormat::parse("json"), None);
        assert_eq!(ExportFormat::parse("pdf"), None);
    }

    #[test]
    fn sizes_are_labeled_in_units_a_reader_judges() {
        assert_eq!(size_label(0), "0 B");
        assert_eq!(size_label(1023), "1023 B");
        assert_eq!(size_label(1024), "1.0 KB");
        assert_eq!(size_label(1536), "1.5 KB");
        assert_eq!(size_label(3 * 1024 * 1024), "3.0 MB");
    }
}
