use std::io::{self, IsTerminal as _, Write as _};
use std::time::{Duration, Instant};

use anyhow::{ensure, Context as _};
use crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::{
        self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode,
        KeyModifiers,
    },
    execute, queue,
    style::{Attribute, SetAttribute},
    terminal::{
        self, Clear, ClearType, DisableLineWrap, EnableLineWrap,
        EnterAlternateScreen, LeaveAlternateScreen,
    },
};
use jiff::Timestamp;
use rbw::protocol::{
    Action, DecryptItem, YoloKey, YoloPolicy, YOLO_FIELD, YOLO_MAX_SECONDS,
};

use textwrap::core::display_width;

use crate::{actions, service, text::printable};

pub fn duration(input: &str) -> Result<u64, &'static str> {
    let mut chars = input.chars();
    let unit = match chars.next_back() {
        Some('h') => 3600,
        Some('m') => 60,
        Some('s') => 1,
        _ => {
            return Err("use hours, minutes or seconds, e.g. 8h, 30m or 90s")
        }
    };
    chars
        .as_str()
        .parse::<u64>()
        .ok()
        .filter(|_| !input.starts_with('+'))
        .and_then(|n| n.checked_mul(unit))
        .filter(|n| (1..=YOLO_MAX_SECONDS).contains(n))
        .ok_or("expected a whole number of hours, minutes or seconds from 1s to 24h")
}

fn custom_duration(input: &str) -> Result<u64, &'static str> {
    if matches!(input.chars().next_back(), Some('h' | 'm' | 's')) {
        return duration(input);
    }
    input
        .parse::<u64>()
        .ok()
        .filter(|_| !input.starts_with('+'))
        .and_then(|hours| hours.checked_mul(3600))
        .filter(|n| (1..=YOLO_MAX_SECONDS).contains(n))
        .ok_or(
            "enter a whole number of hours from 1 to 24 (or e.g. 30m, 90s)",
        )
}

// Checking the version with ensure_agent would stop an older agent and
// lock its vault. Let a compatible agent answer even across upgrades.
const AGENT_HINT: &str = "could not confirm SSH YOLO state; if you upgraded rbw, run `rbw stop-agent` to end the old agent and lock the vault";

pub fn status() -> anyhow::Result<()> {
    if service::agent_running()? {
        show_status(Action::YoloStatus, true).context(AGENT_HINT)
    } else {
        println!("SSH YOLO is off (agent not running)");
        Ok(())
    }
}

pub fn off() -> anyhow::Result<()> {
    if service::agent_running()? {
        actions::yolo_off().context(AGENT_HINT)?;
    }
    println!("SSH YOLO is off");
    Ok(())
}

fn scope(allow_forwarded: bool) -> &'static str {
    if allow_forwarded {
        "Local and one OpenSSH forwarding hop (any host)"
    } else {
        "Local only"
    }
}

fn show_status(action: Action, show_details: bool) -> anyhow::Result<()> {
    let requested_forwarding = matches!(
        action,
        Action::YoloStart {
            allow_forwarded: true,
            ..
        }
    );
    let (keys, expires_at, allow_forwarded) = actions::yolo_status(action)?;
    ensure!(
        !requested_forwarding || allow_forwarded,
        "SSH YOLO started locally only; restart the older rbw-agent before using --allow-forwarded"
    );
    if let Some(expiry) = expires_at {
        let expires = Timestamp::from_second(expiry.try_into()?)?;
        let remaining =
            (expires.as_second() - Timestamp::now().as_second()).max(0);
        println!(
            "SSH YOLO expires at {expires} ({:02}h {:02}m {:02}s remaining)",
            remaining / 3600,
            remaining / 60 % 60,
            remaining % 60
        );
        if show_details {
            println!("Scope: {}", scope(allow_forwarded));
            for row in rows(&keys, false) {
                println!("  {row}");
            }
        }
    } else {
        println!("SSH YOLO is off");
    }
    Ok(())
}

// Rust's formatting width counts characters rather than terminal cells.
// Include the organization marker in the first column when configuring keys.
fn rows(
    keys: &[YoloKey],
    show_org: bool,
) -> impl Iterator<Item = String> + '_ {
    let widths = move |key: &YoloKey| {
        (
            owner(key, show_org).len()
                + display_width(&printable(&key.name, true)),
            display_width(&printable(&key.algorithm, true)),
        )
    };
    let (names, algorithms) = keys
        .iter()
        .map(widths)
        .fold((0, 0), |(a, b), (x, y)| (a.max(x), b.max(y)));
    keys.iter().map(move |key| {
        let (name, algorithm) = widths(key);
        format!(
            "{}{}{:n$}{}{:a$}{}",
            owner(key, show_org),
            printable(&key.name, true),
            "",
            printable(&key.algorithm, true),
            "",
            printable(&key.fingerprint, true),
            n = names - name + 2,
            a = algorithms - algorithm + 2
        )
    })
}

// The server doesn't report a percentage. Keep the wait visible without
// polling the agent or delaying a fast response for the next tick.
fn progress<T>(
    message: &str,
    run: impl FnOnce() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let started = Instant::now();
    eprint!("{message}... (0s)");
    let result = std::thread::scope(|scope| {
        let (done, wait) = std::sync::mpsc::channel::<()>();
        scope.spawn(move || {
            while matches!(
                wait.recv_timeout(Duration::from_secs(1)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) {
                eprint!("\r{message}... ({}s)", started.elapsed().as_secs());
            }
        });
        let result = run();
        drop(done);
        result
    });
    let outcome = if result.is_ok() { "done" } else { "failed" };
    eprintln!(
        "\r{message}... {outcome} ({}s)",
        started.elapsed().as_secs()
    );
    result
}

fn interactive_keys(sync: bool) -> anyhow::Result<Vec<YoloKey>> {
    ensure!(
        !crate::scripting::noninteractive()
            && io::stdin().is_terminal()
            && io::stdout().is_terminal()
            && io::stderr().is_terminal(),
        "SSH YOLO requires an interactive terminal (no redirection or RBW_NONINTERACTIVE)"
    );
    crate::commands::ensure_agent()?;
    if !crate::scripting::unlock_for_program()? {
        // Both a new login and finishing an interrupted one sync the
        // vault. Count that as the requested refresh, never do it twice.
        let login = crate::commands::load_db_meta()
            .ok()
            .filter(|db| !db.needs_login());
        if login
            .as_ref()
            .is_none_or(|db| db.protected_private_key.is_none())
        {
            if !sync {
                return Err(rbw::error::coded(
                    rbw::protocol::ErrorCode::NotLoggedIn,
                    "no complete local login; run `rbw login` first",
                ));
            }
            if login.is_none() {
                // Login can give the same terminal to pinentry. Never
                // redraw a timer over a password or two-step prompt.
                let started = Instant::now();
                eprintln!("Logging in and syncing vault...");
                let result = actions::login();
                let outcome = if result.is_ok() { "done" } else { "failed" };
                eprintln!(
                    "Login and sync {outcome} ({}s)",
                    started.elapsed().as_secs()
                );
                result?;
            } else {
                progress("Syncing vault", actions::login)?;
            }
            actions::unlock()?;
            return actions::yolo_keys(false);
        }
        actions::unlock()?;
    }
    if sync {
        progress("Syncing vault", || actions::yolo_keys(true))
    } else {
        actions::yolo_keys(false)
    }
}

pub fn start(
    seconds: Option<u64>,
    sync: bool,
    allow_forwarded: bool,
) -> anyhow::Result<()> {
    let keys = interactive_keys(sync)?;
    if keys.is_empty() {
        if sync {
            anyhow::bail!("no SSH keys found after syncing the vault");
        }
        anyhow::bail!("no SSH keys in the local list; if you added one, refresh with `rbw ssh-agent yolo on --sync`");
    }
    let enabled: Vec<_> = keys
        .iter()
        .filter(|key| key.policy == YoloPolicy::Enabled)
        .collect();
    if enabled.is_empty() {
        for (key, row) in keys.iter().zip(rows(&keys, false)) {
            let (mark, note) = key_status(key);
            if let Some(note) = note {
                eprintln!("  {mark} {row}  ({note})");
            } else {
                eprintln!("  {mark} {row}");
            }
        }
        eprintln!("Run `rbw ssh-agent yolo keys` to configure allowed keys.");
        if !sync {
            eprintln!("If you changed keys elsewhere, refresh with `rbw ssh-agent yolo on --sync`.");
        }
        anyhow::bail!("no eligible SSH keys");
    }
    let seconds = if let Some(n) = seconds {
        n
    } else {
        let mut out = io::stdout().lock();
        let _screen = Screen::open(&mut out)?;
        choose_time(&mut out)?
    };
    print_summary(&keys, enabled.len(), seconds, allow_forwarded)?;
    let fingerprints = enabled
        .into_iter()
        .map(|key| key.fingerprint.clone())
        .collect();
    show_status(
        Action::YoloStart {
            fingerprints,
            seconds,
            allow_forwarded,
        },
        false,
    )
}

pub fn keys() -> anyhow::Result<()> {
    let keys = interactive_keys(true)?;
    if keys.is_empty() {
        println!("No SSH keys found in the vault.");
        return Ok(());
    }
    if !keys.iter().any(|key| key.target.is_some()) {
        for (key, row) in keys.iter().zip(rows(&keys, true)) {
            if let Some(reason) = blocked_for_keys(key) {
                println!("Skipped: {row} ({reason})");
            }
        }
        println!("No editable SSH keys found. Nothing changed.");
        return Ok(());
    }
    let selected = {
        let mut out = io::stdout().lock();
        let _screen = Screen::open(&mut out)?;
        choose_keys(&mut out, &keys)?
    };
    let changes: Vec<_> = keys
        .iter()
        .zip(selected)
        .filter_map(|(key, checked)| {
            key.target.as_ref()?;
            let was_checked = key.policy == YoloPolicy::Enabled;
            (checked != was_checked).then_some((key, checked))
        })
        .collect();
    if changes.is_empty() {
        println!("No changes to SSH YOLO keys.");
        return Ok(());
    }
    let changed_keys: Vec<_> =
        changes.iter().map(|(key, _)| (*key).clone()).collect();
    println!(
        "Update {YOLO_FIELD} in Bitwarden (this does not start signing):"
    );
    for (row, (_, checked)) in rows(&changed_keys, true).zip(&changes) {
        let setting = if *checked { "checked  " } else { "unchecked" };
        println!("  {setting}  {row}");
    }
    println!("Editing a key ends any active YOLO authorization on sync.");
    ask("Save these changes to Bitwarden?")?;
    for (index, (key, checked)) in changes.iter().enumerate() {
        let message = format!(
            "Saving and syncing checkbox {}/{}",
            index + 1,
            changes.len()
        );
        progress(&message, || save_checkbox(key, *checked)).with_context(|| {
            format!(
                "{} of {} updates confirmed before this key; run `rbw ssh-agent yolo keys` again to check what remains",
                index,
                changes.len()
            )
        })?;
    }
    let noun = if changes.len() == 1 { "key" } else { "keys" };
    println!(
        "Updated {} SSH {noun}. Run `rbw ssh-agent yolo on` to authorize signing.",
        changes.len()
    );
    Ok(())
}

fn owner(key: &YoloKey, show_org: bool) -> &'static str {
    if show_org && key.target.as_ref().is_some_and(|target| target.shared) {
        "[organization] "
    } else {
        ""
    }
}

fn save_checkbox(key: &YoloKey, checked: bool) -> anyhow::Result<()> {
    use crate::commands;
    let target = key
        .target
        .as_ref()
        .context("only editable SSH keys can be updated")?;
    // Load the current tokens after the preceding write and sync. Keep
    // the revision from the selection, not a newer one we didn't show.
    let db = commands::load_db()?;
    let entry = db
        .entries
        .iter()
        .find(|e| e.id == target.id)
        .context("SSH key no longer available")?;
    crate::items::check_writable(entry)?;
    ensure!(
        entry.revision_date.as_ref() == Some(&target.revision)
            && entry.org_id.is_some() == target.shared
            && entry.discoverable()
            && !entry.master_password_reprompt()
            && matches!(entry.data, rbw::db::EntryData::SshKey { .. }),
        "SSH key changed since selection; nothing written for this key"
    );
    let mut name_items = Vec::with_capacity(entry.fields.len());
    for field in &entry.fields {
        let cipherstring = field.name.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "SSH key has an unnamed custom field; nothing written for this key"
            )
        })?;
        name_items.push(DecryptItem {
            cipherstring,
            entry_key: entry.key.clone(),
            org_id: entry.org_id.clone(),
        });
    }
    let decrypted_names = actions::decrypt_many_noninteractive(name_items)?;
    let mut matching_indices = Vec::new();
    for (index, result) in decrypted_names.into_iter().enumerate() {
        let name = result.map_err(|_| {
            anyhow::anyhow!(
                "could not read custom field names; nothing written for this key"
            )
        })?;
        if name == YOLO_FIELD {
            matching_indices.push(index);
        }
    }
    let encrypt = |text| {
        actions::encrypt(text, entry.key.as_deref(), entry.org_id.as_deref())
    };
    let value = encrypt(if checked { "true" } else { "false" })?;
    let mut fields = entry.fields.clone();
    match key.policy {
        YoloPolicy::Missing => {
            ensure!(
                matching_indices.is_empty(),
                "SSH key custom fields changed since selection; nothing written for this key"
            );
            fields.push(rbw::db::Field {
                ty: Some(rbw::api::FieldType::Boolean),
                name: Some(encrypt(YOLO_FIELD)?),
                value: Some(value),
                linked_id: None,
            });
        }
        YoloPolicy::Enabled | YoloPolicy::Disabled => {
            ensure!(
                matching_indices.len() == 1,
                "SSH key custom fields changed since selection; nothing written for this key"
            );
            let field = &mut fields[matching_indices[0]];
            ensure!(
                field.ty == Some(rbw::api::FieldType::Boolean)
                    && field.linked_id.is_none(),
                "SSH key custom fields changed since selection; nothing written for this key"
            );
            field.value = Some(value);
        }
        _ => anyhow::bail!("SSH key cannot be updated"),
    }
    let edited = (
        entry.name.clone(),
        entry.data.clone(),
        fields,
        entry.notes.clone(),
        entry.history.clone(),
    );
    let written =
        commands::write_edit(&db, commands::user_id(&db)?, entry, &edited)?;
    commands::after_server_write(written, |_| Ok(()))
}

fn print_summary(
    keys: &[YoloKey],
    enabled_count: usize,
    seconds: u64,
    allow_forwarded: bool,
) -> anyhow::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "SSH keys ({enabled_count} enabled):")?;
    for (key, row) in keys.iter().zip(rows(keys, false)) {
        let (mark, note) = key_status(key);
        if let Some(note) = note {
            writeln!(out, "  {mark} {row}  ({note})")?;
        } else {
            writeln!(out, "  {mark} {row}")?;
        }
    }
    writeln!(out, "Scope: {}", scope(allow_forwarded))?;
    if allow_forwarded {
        writeln!(
            out,
            "Trust every host you forward to. A relay can hide further hops."
        )?;
    }
    writeln!(
        out,
        "Any program with access to the SSH agent can use the checked keys, even after the vault locks automatically."
    )?;
    writeln!(
        out,
        "Waiting for verification ({:02}h {:02}m {:02}s)...",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )?;
    out.flush()?;
    Ok(())
}

fn ask(question: &str) -> anyhow::Result<()> {
    let mut out = io::stdout().lock();
    write!(out, "{question} [y/N] ")?;
    let _input = RawInput::open(&mut out)?;
    let mut yes = false;
    loop {
        match read_key(&mut out)? {
            KeyCode::Char('y' | 'Y') if !yes => {
                write!(out, "y")?;
                yes = true;
            }
            KeyCode::Backspace if yes => {
                write!(out, "\x08 \x08")?;
                yes = false;
            }
            KeyCode::Enter if yes => {
                write!(out, "\r\n")?;
                return Ok(());
            }
            KeyCode::Null => (),
            _ => {
                write!(out, "\r\n")?;
                anyhow::bail!("cancelled");
            }
        }
    }
}

// Restore the terminal before handing it to pinentry, including when Esc,
// Ctrl-C or an I/O error cancels a prompt. Pasting cannot answer a prompt.
struct RawInput;

impl RawInput {
    fn open(out: &mut impl io::Write) -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        let input = Self;
        execute!(out, EnableBracketedPaste)?;
        Ok(input)
    }
}

impl Drop for RawInput {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), DisableBracketedPaste);
        let _ = terminal::disable_raw_mode();
    }
}

struct Screen {
    _input: RawInput,
}

impl Screen {
    fn open(out: &mut impl io::Write) -> io::Result<Self> {
        let screen = Self {
            _input: RawInput::open(out)?,
        };
        execute!(out, EnterAlternateScreen, DisableLineWrap, Hide)?;
        Ok(screen)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = execute!(
            io::stdout(),
            SetAttribute(Attribute::Reset),
            Show,
            EnableLineWrap,
            LeaveAlternateScreen
        );
    }
}

fn read_key(out: &mut impl io::Write) -> anyhow::Result<KeyCode> {
    out.flush()?;
    loop {
        match event::read()? {
            Event::Key(key) if key.is_press() => {
                if key.code == KeyCode::Esc
                    || (key.modifiers.contains(KeyModifiers::CONTROL)
                        && matches!(key.code, KeyCode::Char('c' | 'd')))
                {
                    anyhow::bail!("cancelled");
                }
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                {
                    return Ok(key.code);
                }
            }
            Event::Resize(..) => return Ok(KeyCode::Null),
            _ => (),
        }
    }
}

fn key_status(key: &YoloKey) -> (&'static str, Option<&'static str>) {
    match key.policy {
        YoloPolicy::Enabled => ("[x]", None),
        YoloPolicy::Disabled => ("[ ]", Some("unchecked")),
        YoloPolicy::Missing => ("[ ]", Some("not configured")),
        YoloPolicy::DuplicateKey => ("[-]", Some("duplicate SSH key")),
        YoloPolicy::Reprompt => ("[-]", Some("master password re-prompt")),
        YoloPolicy::ReadOnly => ("[-]", Some("read-only item")),
        YoloPolicy::InvalidField => (
            "[-]",
            Some("check for duplicate, invalid or unreadable custom fields"),
        ),
        YoloPolicy::Unavailable => {
            ("[-]", Some("key or revision unavailable"))
        }
    }
}

fn blocked_for_keys(key: &YoloKey) -> Option<&'static str> {
    if key.target.is_some() {
        return None;
    }
    match key.policy {
        YoloPolicy::Enabled if key.read_only => {
            Some("checked, read-only item")
        }
        YoloPolicy::Enabled => Some("checked, key or revision unavailable"),
        YoloPolicy::Disabled if key.read_only => {
            Some("unchecked, read-only item")
        }
        YoloPolicy::Disabled => {
            Some("unchecked, key or revision unavailable")
        }
        YoloPolicy::DuplicateKey => Some("duplicate SSH key"),
        YoloPolicy::Reprompt => Some("master password re-prompt"),
        YoloPolicy::ReadOnly => Some("read-only item"),
        YoloPolicy::InvalidField => {
            Some("check for duplicate, invalid or unreadable custom fields")
        }
        YoloPolicy::Missing | YoloPolicy::Unavailable => {
            Some("key or revision unavailable")
        }
    }
}

struct Choice {
    name: String,
    fingerprint: String,
    search: String,
    selected: bool,
    eligible: bool,
}

impl Choice {
    fn new(key: &YoloKey) -> Self {
        let mut name = format!(
            "{}{}  {}",
            owner(key, true),
            printable(&key.algorithm, true),
            printable(&key.name, true)
        );
        if let Some(reason) = blocked_for_keys(key) {
            name.push_str(" — ");
            name.push_str(reason);
        }
        let fingerprint = printable(&key.fingerprint, true).into_owned();
        Self {
            search: format!("{name} {fingerprint}").to_lowercase(),
            name,
            fingerprint,
            selected: key.policy == YoloPolicy::Enabled,
            eligible: key.target.is_some(),
        }
    }

    fn toggle(&mut self) {
        if self.eligible {
            self.selected = !self.selected;
        }
    }
}

// Filtering changes only the view. The selected set always refers to the
// original list, including keys outside the current page or search.
fn choose_keys(
    out: &mut impl io::Write,
    keys: &[YoloKey],
) -> anyhow::Result<Vec<bool>> {
    let mut choices: Vec<_> = keys.iter().map(Choice::new).collect();
    let title = "SSH YOLO keys";
    let mut visible: Vec<_> = (0..keys.len()).collect();
    let mut cursor = choices
        .iter()
        .position(|c| c.eligible)
        .context("no editable keys")?;
    let mut filter = String::new();
    loop {
        let height = terminal_size::terminal_size().map_or(24, |(_, h)| h.0);
        let rows = usize::from(height.saturating_sub(3) / 2);
        ensure!(rows > 0, "terminal too small for SSH key selection");
        let first = cursor
            .saturating_sub(rows / 2)
            .min(visible.len().saturating_sub(rows));
        let count = choices.iter().filter(|c| c.selected).count();
        queue!(out, MoveTo(0, 0), Clear(ClearType::All))?;
        let hint = if visible.is_empty() {
            "No matching keys. Backspace: edit filter  Esc: cancel"
        } else {
            "Up/down: move  Space: toggle  Enter: review  Esc: cancel"
        };
        write!(
            out,
            "{title}: {count} checked (including hidden), {} matching\r\n\
            {hint}\r\n\
            Type to filter: {filter}\r\n",
            visible.len()
        )?;
        for (i, &index) in visible.iter().enumerate().skip(first).take(rows) {
            let choice = &choices[index];
            if !choice.eligible {
                queue!(out, SetAttribute(Attribute::Dim))?;
            }
            let mark = if !choice.eligible {
                "[-] blocked"
            } else if choice.selected {
                "[x]"
            } else {
                "[ ]"
            };
            let pointer = if cursor == i { '>' } else { ' ' };
            write!(
                out,
                "{pointer} {mark} {}\r\n      {}",
                choice.name, choice.fingerprint
            )?;
            if !choice.eligible {
                queue!(out, SetAttribute(Attribute::Reset))?;
            }
            if i + 1 < (first + rows).min(visible.len()) {
                write!(out, "\r\n")?;
            }
        }
        match read_key(out)? {
            KeyCode::Up => cursor = cursor.saturating_sub(1),
            KeyCode::Down if cursor + 1 < visible.len() => cursor += 1,
            KeyCode::Char(' ') => {
                if let Some(&index) = visible.get(cursor) {
                    choices[index].toggle();
                }
            }
            KeyCode::Enter if !visible.is_empty() => {
                return Ok(choices
                    .into_iter()
                    .map(|choice| choice.selected)
                    .collect());
            }
            code @ (KeyCode::Char(_) | KeyCode::Backspace) => {
                if let KeyCode::Char(c) = code {
                    if !rbw::text::acts_on(
                        filter.chars().next_back(),
                        c,
                        None,
                    ) {
                        filter.push(c);
                    }
                } else {
                    filter.pop();
                }
                let query = filter.to_lowercase();
                visible.clear();
                visible.extend(choices.iter().enumerate().filter_map(
                    |(i, c)| c.search.contains(&query).then_some(i),
                ));
                cursor = 0;
            }
            _ => (),
        }
    }
}

fn choose_time(out: &mut impl io::Write) -> anyhow::Result<u64> {
    let presets = ["8h", "16h", "Custom (hours)"];
    let mut cursor: usize = 0;
    loop {
        queue!(out, MoveTo(0, 0), Clear(ClearType::All))?;
        write!(
            out,
            "Signing time (up/down, Enter to choose, Esc to cancel)"
        )?;
        for (i, preset) in presets.iter().enumerate() {
            let pointer = if i == cursor { '>' } else { ' ' };
            write!(out, "\r\n{pointer} {preset}")?;
        }
        match read_key(out)? {
            KeyCode::Up => cursor = cursor.saturating_sub(1),
            KeyCode::Down if cursor + 1 < presets.len() => cursor += 1,
            KeyCode::Enter if cursor + 1 == presets.len() => break,
            KeyCode::Enter => {
                return duration(presets[cursor]).map_err(anyhow::Error::msg);
            }
            _ => (),
        }
    }
    let mut input = String::new();
    let mut error = None;
    loop {
        queue!(out, MoveTo(0, 0), Clear(ClearType::All))?;
        write!(out, "Signing time in hours (1-24, or e.g. 30m): {input}")?;
        if let Some(message) = error.take() {
            write!(out, "\r\n{message}. Backspace: edit  Esc: cancel")?;
        }
        match read_key(out)? {
            KeyCode::Char(c) if c.is_ascii_graphic() => input.push(c),
            KeyCode::Backspace => {
                input.pop();
            }
            KeyCode::Enter => match custom_duration(&input) {
                Ok(seconds) => return Ok(seconds),
                Err(message) => error = Some(message),
            },
            _ => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbw::protocol::YoloTarget;

    #[test]
    fn rejects_out_of_range_and_ambiguous_durations() {
        assert_eq!(duration("1440m"), Ok(86_400));
        assert_eq!(duration("1s"), Ok(1));
        assert_eq!(duration("16h"), Ok(57_600));
        for bad in [
            "",
            "0h",
            "24",
            "-1m",
            "+1s",
            "1.5h",
            "25h",
            "1441m",
            "86401s",
            "18446744073709551615h",
            "1日",
        ] {
            assert!(duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn custom_duration_accepts_plain_hours_and_explicit_units() {
        assert_eq!(custom_duration("1"), Ok(3_600));
        assert_eq!(custom_duration("8"), Ok(28_800));
        assert_eq!(custom_duration("16"), Ok(57_600));
        assert_eq!(custom_duration("24"), Ok(86_400));
        assert_eq!(custom_duration("30m"), Ok(1_800));
        assert_eq!(custom_duration("90s"), Ok(90));
        for bad in ["", "0", "25", "-1", "+2", "1.5", "25h", "0m"] {
            assert!(custom_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn columns_align_by_display_width_including_shared_items() {
        let key = |name: &str, algorithm: &str| YoloKey {
            name: name.into(),
            algorithm: algorithm.into(),
            fingerprint: "SHA256:test".into(),
            policy: YoloPolicy::Enabled,
            target: None,
            read_only: false,
        };
        let mut list = [
            key("test ssh", "ssh-ed25519"),
            key("开发密钥", "ssh-rsa"),
            key("longer-key", "ssh-ed25519"),
        ];
        for shared in [false, true] {
            if shared {
                list[1].target = Some(YoloTarget {
                    id: "id".into(),
                    revision: "rev".into(),
                    shared: true,
                });
            }
            let expected = if shared { 25 } else { 12 };
            for row in rows(&list, true) {
                assert_eq!(
                    display_width(row.split_once("ssh-").unwrap().0),
                    expected
                );
                assert_eq!(
                    display_width(row.split_once("SHA256:").unwrap().0),
                    expected + 13
                );
            }
        }
    }

    #[test]
    fn blocked_keys_cannot_be_toggled_and_labels_are_single_line() {
        let mut key = YoloKey {
            name: "prod\r\n[x] fake".into(),
            algorithm: "ssh-\x1b[2K".into(),
            fingerprint: "SHA256:\u{202e}abc".into(),
            policy: YoloPolicy::Reprompt,
            target: None,
            read_only: false,
        };
        let mut choice = Choice::new(&key);
        choice.toggle();
        assert!(!choice.selected);
        assert_eq!(
            choice.name,
            "ssh-?[2K  prod??[x] fake — master password re-prompt"
        );
        assert_eq!(choice.fingerprint, "SHA256:?abc");
        assert_eq!(
            rows(std::slice::from_ref(&key), false).next().unwrap(),
            "prod??[x] fake  ssh-?[2K  SHA256:?abc"
        );
        key.policy = YoloPolicy::Missing;
        key.target = Some(YoloTarget {
            id: "new".into(),
            revision: "now".into(),
            shared: false,
        });
        let mut new = Choice::new(&key);
        assert!(new.eligible);
        assert!(!new.selected);
        new.toggle();
        assert!(new.selected);

        key.policy = YoloPolicy::Enabled;
        let mut allowed = Choice::new(&key);
        assert!(allowed.eligible);
        assert!(allowed.selected);
        allowed.toggle();
        assert!(!allowed.selected);

        key.target = None;
        key.read_only = true;
        let mut ro_enabled = Choice::new(&key);
        assert!(!ro_enabled.eligible);
        assert!(ro_enabled.selected);
        ro_enabled.toggle();
        assert!(ro_enabled.selected);
    }
}
