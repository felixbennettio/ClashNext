use crate::live_cli::ControllerArgs;
use serde_json::Value;

#[cfg_attr(target_os = "ios", allow(dead_code))]
pub(crate) const NON_TTY_CUI_HINT: &str =
    "non-interactive terminal; use 'cn groups --group <GROUP> --select <MEMBER>' or 'cn mode <rule|global|direct>'";

#[derive(clap::Args, Clone, Debug)]
pub(crate) struct CuiArgs {
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Optional policy group name to pre-focus.
    #[arg(long)]
    pub group: Option<String>,
    /// URL used when triggering a live latency probe (`t`).
    #[arg(long, default_value = "https://www.gstatic.com/generate_204")]
    pub probe_url: String,
    /// Optional exit-IP metadata URL used when triggering a live probe (`t`).
    #[arg(long)]
    pub exit_url: Option<String>,
    /// Probe timeout in milliseconds (`t`).
    #[arg(long, default_value_t = 4000)]
    pub timeout_ms: u64,
    /// Emit structured Contract v2 JSON confirmation after selection.
    #[arg(long)]
    pub json: bool,
}

#[cfg(target_os = "ios")]
pub(crate) fn run(_args: CuiArgs) -> Result<Option<Value>, String> {
    Err("interactive CUI is not supported on iOS; use controller API".into())
}

#[cfg(not(target_os = "ios"))]
mod imp {
    use super::{CuiArgs, NON_TTY_CUI_HINT};
    use crate::live_cli::{block_on_cli, write_stdout, LiveClient};
    use cn_client::{GroupSnapshotV2, RuntimeNodeSnapshotV2, RuntimeSnapshotV2};
    use crossterm::{
        cursor::{Hide, MoveToColumn, MoveUp, Show},
        event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
        execute, queue,
        style::{Color, ResetColor, SetBackgroundColor, SetForegroundColor},
        terminal::{self, Clear, ClearType},
    };
    use serde_json::{json, Value};
    use std::{
        io::{self, IsTerminal, Write},
        sync::Once,
        time::Duration,
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum CuiFocus {
        Groups,
        Candidates,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum CuiCommand {
        None,
        Cancel,
        Probe {
            target: String,
            url_override: Option<String>,
        },
        Confirm {
            group: String,
            member: String,
        },
    }

    pub(crate) struct CuiModel {
        pub snapshot: RuntimeSnapshotV2,
        pub endpoint: String,
        pub focus: CuiFocus,
        pub group_query: String,
        pub candidate_query: String,
        pub filter_locked: bool,
        pub selected_group_name: String,
        pub group_cursor: usize,
        pub candidate_cursor: usize,
        pub status_note: String,
    }

    fn char_display_width(ch: char) -> usize {
        if ch.is_control() {
            0
        } else if ch.is_ascii() {
            1
        } else {
            let cp = ch as u32;
            if (0x1100..=0x115F).contains(&cp)
                || (0x2E80..=0xA4CF).contains(&cp)
                || (0xAC00..=0xD7A3).contains(&cp)
                || (0xF900..=0xFAFF).contains(&cp)
                || (0xFE10..=0xFE6F).contains(&cp)
                || (0xFF01..=0xFF60).contains(&cp)
                || (0xFFE0..=0xFFE6).contains(&cp)
                || (0x1F300..=0x1FAFF).contains(&cp)
            {
                2
            } else {
                1
            }
        }
    }

    pub(crate) fn truncate_to_cols(text: &str, max_cols: usize) -> String {
        if max_cols == 0 {
            return String::new();
        }
        let mut used = 0usize;
        let mut out = String::new();
        for ch in text.chars() {
            if ch == '\r' || ch == '\n' {
                continue;
            }
            let w = char_display_width(ch);
            if used.saturating_add(w) > max_cols {
                break;
            }
            used += w;
            out.push(ch);
        }
        out
    }

    pub(crate) fn fuzzy_score(query: &str, candidate: &str) -> Option<i64> {
        let q = query.trim();
        if q.is_empty() {
            return Some(0);
        }
        let q_low = q.to_ascii_lowercase();
        let c_low = candidate.to_ascii_lowercase();
        if c_low == q_low {
            return Some(10_000);
        }
        if c_low.starts_with(&q_low) {
            return Some(5_000 - (c_low.len() as i64));
        }
        if let Some(pos) = c_low.find(&q_low) {
            return Some(2_500 - (pos as i64) * 8 - (c_low.len() as i64));
        }
        let q_chars: Vec<char> = q_low.chars().collect();
        let c_chars: Vec<char> = c_low.chars().collect();
        let mut qi = 0usize;
        let mut score = 500i64;
        let mut prev_match_idx: Option<usize> = None;
        for (ci, &ch) in c_chars.iter().enumerate() {
            if qi < q_chars.len() && ch == q_chars[qi] {
                if let Some(prev) = prev_match_idx {
                    if ci == prev + 1 {
                        score += 24;
                    } else {
                        score -= (ci - prev - 1) as i64;
                    }
                }
                if ci == 0 || matches!(c_chars[ci - 1], '-' | '_' | '.' | '/' | ' ' | ':') {
                    score += 18;
                }
                prev_match_idx = Some(ci);
                qi += 1;
            }
        }
        if qi == q_chars.len() {
            Some(score - (c_chars.len() as i64))
        } else {
            None
        }
    }

    fn ordered_group_names(snap: &RuntimeSnapshotV2) -> Vec<String> {
        let mut out = Vec::new();
        for name in &snap.group_order {
            if snap.groups.contains_key(name) {
                out.push(name.clone());
            }
        }
        for name in snap.groups.keys() {
            if !out.iter().any(|g| g == name) {
                out.push(name.clone());
            }
        }
        out
    }

    fn choose_initial_group(
        snap: &RuntimeSnapshotV2,
        requested: Option<&str>,
    ) -> Result<String, String> {
        let order = ordered_group_names(snap);
        if order.is_empty() {
            return Err("runtime snapshot contains no policy groups".into());
        }
        if let Some(req) = requested {
            if snap.groups.contains_key(req) {
                return Ok(req.to_owned());
            }
            if let Some(found) = order.iter().find(|g| g.eq_ignore_ascii_case(req)) {
                return Ok(found.clone());
            }
            return Err(format!("unknown policy group '{req}'"));
        }
        if snap.mode.eq_ignore_ascii_case("global") && snap.groups.contains_key("GLOBAL") {
            return Ok("GLOBAL".to_owned());
        }
        if let Some(g) = order.iter().find(|g| {
            g.as_str() != "GLOBAL"
                && snap
                    .groups
                    .get(*g)
                    .is_some_and(|info| info.kind == "select")
        }) {
            return Ok(g.clone());
        }
        if let Some(g) = order.iter().find(|g| {
            snap.groups
                .get(*g)
                .is_some_and(|info| info.kind == "select")
        }) {
            return Ok(g.clone());
        }
        Ok(order[0].clone())
    }

    fn format_opt_ms(v: Option<u64>) -> String {
        match v {
            Some(ms) => format!("{ms}ms"),
            None => "-".to_owned(),
        }
    }

    fn format_node_metrics(node: &RuntimeNodeSnapshotV2) -> (String, String) {
        let health = if node.healthy { "UP" } else { "DOWN" };
        let hs = format_opt_ms(node.handshake_rtt_ms);
        let probe = format_opt_ms(node.probe_rtt_ms);
        let ewma = format_opt_ms(node.ewma_rtt_ms);
        let stability = format!("{}/{}", node.success_count, node.failure_count);
        let err = node.last_error.as_deref().unwrap_or("none");
        let exit = match &node.exit_observation {
            Some(obs) => {
                let mut s = obs.exit_ip.clone();
                if let Some(cc) = obs.country_code.as_deref() {
                    if !cc.is_empty() {
                        s.push_str(&format!(" [{cc}]"));
                    }
                }
                if let Some(asn) = obs.asn.as_deref() {
                    if !asn.is_empty() {
                        s.push_str(&format!(" {asn}"));
                    }
                }
                s
            }
            None => "-".to_owned(),
        };
        let metrics = format!(
            "[{}] {} hs={} probe={} ewma={} ok/fail={} err={}",
            node.protocol, health, hs, probe, ewma, stability, err
        );
        (metrics, format!("    exit={exit}"))
    }

    impl CuiModel {
        pub(crate) fn new(
            snapshot: RuntimeSnapshotV2,
            endpoint: String,
            requested_group: Option<&str>,
        ) -> Result<Self, String> {
            let initial_group = choose_initial_group(&snapshot, requested_group)?;
            let mut model = Self {
                snapshot,
                endpoint,
                focus: CuiFocus::Candidates,
                group_query: String::new(),
                candidate_query: String::new(),
                filter_locked: false,
                selected_group_name: initial_group,
                group_cursor: 0,
                candidate_cursor: 0,
                status_note:
                    "Type to filter | Tab/←/→ switch pane | ↑/↓ move | t probe | Enter apply | Esc cancel"
                        .to_owned(),
            };
            model.sync_cursors_to_current();
            Ok(model)
        }

        pub(crate) fn update_snapshot(&mut self, snap: RuntimeSnapshotV2, note: Option<String>) {
            let current_candidate = self.highlighted_candidate();
            self.snapshot = snap;
            if !self.snapshot.groups.contains_key(&self.selected_group_name) {
                if let Ok(fallback) = choose_initial_group(&self.snapshot, None) {
                    self.selected_group_name = fallback;
                }
            }
            let groups = self.filtered_groups();
            if let Some(pos) = groups.iter().position(|g| g == &self.selected_group_name) {
                self.group_cursor = pos;
            } else {
                self.group_cursor = self.group_cursor.min(groups.len().saturating_sub(1));
                if let Some(g) = groups.get(self.group_cursor) {
                    self.selected_group_name = g.clone();
                }
            }
            let cands = self.filtered_candidates();
            if let Some(prev) = current_candidate {
                if let Some(pos) = cands.iter().position(|c| c == &prev) {
                    self.candidate_cursor = pos;
                } else {
                    self.candidate_cursor =
                        self.candidate_cursor.min(cands.len().saturating_sub(1));
                }
            } else {
                self.candidate_cursor = self.candidate_cursor.min(cands.len().saturating_sub(1));
            }
            if let Some(msg) = note {
                self.status_note = msg;
            }
        }

        fn sync_cursors_to_current(&mut self) {
            let groups = self.filtered_groups();
            if let Some(pos) = groups.iter().position(|g| g == &self.selected_group_name) {
                self.group_cursor = pos;
            } else if let Some(first) = groups.first() {
                self.group_cursor = 0;
                self.selected_group_name = first.clone();
            }
            self.align_candidate_cursor_to_now();
        }

        fn align_candidate_cursor_to_now(&mut self) {
            let now_opt = self
                .snapshot
                .groups
                .get(&self.selected_group_name)
                .map(|g| g.now.clone());
            let cands = self.filtered_candidates();
            if let Some(now) = now_opt {
                if let Some(pos) = cands.iter().position(|m| m == &now) {
                    self.candidate_cursor = pos;
                    return;
                }
            }
            self.candidate_cursor = 0;
        }

        pub(crate) fn filtered_groups(&self) -> Vec<String> {
            let order = ordered_group_names(&self.snapshot);
            if self.group_query.trim().is_empty() {
                return order;
            }
            let mut scored: Vec<(i64, usize, String)> = order
                .into_iter()
                .enumerate()
                .filter_map(|(idx, name)| {
                    let mut best = fuzzy_score(&self.group_query, &name);
                    if best.is_none() {
                        if let Some(g) = self.snapshot.groups.get(&name) {
                            best = fuzzy_score(&self.group_query, &g.now).map(|s| s - 200);
                        }
                    }
                    best.map(|s| (s, idx, name))
                })
                .collect();
            scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            scored.into_iter().map(|(_, _, name)| name).collect()
        }

        pub(crate) fn filtered_candidates(&self) -> Vec<String> {
            let Some(group) = self.snapshot.groups.get(&self.selected_group_name) else {
                return Vec::new();
            };
            if self.candidate_query.trim().is_empty() {
                return group.all.clone();
            }
            let mut scored: Vec<(i64, usize, String)> = group
                .all
                .iter()
                .enumerate()
                .filter_map(|(idx, member)| {
                    let mut best = fuzzy_score(&self.candidate_query, member);
                    if best.is_none() {
                        if let Some(node) = self.snapshot.nodes.get(member) {
                            let meta = format!(
                                "{} {}",
                                node.protocol,
                                node.exit_observation
                                    .as_ref()
                                    .map(|o| format!(
                                        "{} {} {}",
                                        o.exit_ip,
                                        o.country_code.as_deref().unwrap_or(""),
                                        o.asn.as_deref().unwrap_or("")
                                    ))
                                    .unwrap_or_default()
                            );
                            best = fuzzy_score(&self.candidate_query, &meta).map(|s| s - 300);
                        }
                    }
                    best.map(|s| (s, idx, member.clone()))
                })
                .collect();
            scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            scored.into_iter().map(|(_, _, m)| m).collect()
        }

        pub(crate) fn active_group(&self) -> Option<&GroupSnapshotV2> {
            self.snapshot.groups.get(&self.selected_group_name)
        }

        pub(crate) fn highlighted_candidate(&self) -> Option<String> {
            let cands = self.filtered_candidates();
            cands.get(self.candidate_cursor).cloned()
        }

        fn active_query(&self) -> &str {
            match self.focus {
                CuiFocus::Groups => &self.group_query,
                CuiFocus::Candidates => &self.candidate_query,
            }
        }

        fn active_query_mut(&mut self) -> &mut String {
            match self.focus {
                CuiFocus::Groups => &mut self.group_query,
                CuiFocus::Candidates => &mut self.candidate_query,
            }
        }

        fn move_up(&mut self) {
            match self.focus {
                CuiFocus::Groups => {
                    let groups = self.filtered_groups();
                    if groups.is_empty() {
                        return;
                    }
                    if self.group_cursor > 0 {
                        self.group_cursor -= 1;
                    } else {
                        self.group_cursor = groups.len() - 1;
                    }
                    self.selected_group_name = groups[self.group_cursor].clone();
                    self.candidate_query.clear();
                    self.align_candidate_cursor_to_now();
                }
                CuiFocus::Candidates => {
                    let cands = self.filtered_candidates();
                    if cands.is_empty() {
                        return;
                    }
                    if self.candidate_cursor > 0 {
                        self.candidate_cursor -= 1;
                    } else {
                        self.candidate_cursor = cands.len() - 1;
                    }
                }
            }
        }

        fn move_down(&mut self) {
            match self.focus {
                CuiFocus::Groups => {
                    let groups = self.filtered_groups();
                    if groups.is_empty() {
                        return;
                    }
                    self.group_cursor = (self.group_cursor + 1) % groups.len();
                    self.selected_group_name = groups[self.group_cursor].clone();
                    self.candidate_query.clear();
                    self.align_candidate_cursor_to_now();
                }
                CuiFocus::Candidates => {
                    let cands = self.filtered_candidates();
                    if cands.is_empty() {
                        return;
                    }
                    self.candidate_cursor = (self.candidate_cursor + 1) % cands.len();
                }
            }
        }

        pub(crate) fn handle_key(&mut self, key: KeyEvent) -> CuiCommand {
            if key.kind == KeyEventKind::Release {
                return CuiCommand::None;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) {
                match key.code {
                    KeyCode::Char('c') | KeyCode::Char('C') => return CuiCommand::Cancel,
                    KeyCode::Char('p') | KeyCode::Char('P') => {
                        self.move_up();
                        return CuiCommand::None;
                    }
                    KeyCode::Char('n') | KeyCode::Char('N') => {
                        self.move_down();
                        return CuiCommand::None;
                    }
                    KeyCode::Char('u') | KeyCode::Char('U') => {
                        self.active_query_mut().clear();
                        self.filter_locked = false;
                        match self.focus {
                            CuiFocus::Groups => {
                                let groups = self.filtered_groups();
                                if let Some(pos) =
                                    groups.iter().position(|g| g == &self.selected_group_name)
                                {
                                    self.group_cursor = pos;
                                }
                            }
                            CuiFocus::Candidates => {
                                self.align_candidate_cursor_to_now();
                            }
                        }
                        return CuiCommand::None;
                    }
                    KeyCode::Char('t') | KeyCode::Char('T') => {
                        return self.build_probe_command();
                    }
                    _ => {}
                }
            }

            match key.code {
                KeyCode::Esc => CuiCommand::Cancel,
                KeyCode::Tab | KeyCode::BackTab => {
                    self.focus = match self.focus {
                        CuiFocus::Groups => CuiFocus::Candidates,
                        CuiFocus::Candidates => CuiFocus::Groups,
                    };
                    self.filter_locked = false;
                    CuiCommand::None
                }
                KeyCode::Left => {
                    self.focus = CuiFocus::Groups;
                    self.filter_locked = false;
                    CuiCommand::None
                }
                KeyCode::Right => {
                    self.focus = CuiFocus::Candidates;
                    self.filter_locked = false;
                    CuiCommand::None
                }
                KeyCode::Up => {
                    self.move_up();
                    CuiCommand::None
                }
                KeyCode::Down => {
                    self.move_down();
                    CuiCommand::None
                }
                KeyCode::Backspace => {
                    if self.active_query_mut().pop().is_none() {
                        self.filter_locked = false;
                    }
                    self.clamp_after_filter_edit();
                    CuiCommand::None
                }
                KeyCode::Enter => match self.focus {
                    CuiFocus::Groups => {
                        let groups = self.filtered_groups();
                        if let Some(chosen) = groups.get(self.group_cursor).cloned() {
                            self.selected_group_name = chosen;
                            self.candidate_query.clear();
                            self.align_candidate_cursor_to_now();
                            self.focus = CuiFocus::Candidates;
                            self.filter_locked = false;
                        }
                        CuiCommand::None
                    }
                    CuiFocus::Candidates => {
                        let Some(group) = self.active_group() else {
                            self.status_note = "No active group available".to_owned();
                            return CuiCommand::None;
                        };
                        if group.kind != "select" {
                            self.status_note = format!(
                                "Group '{}' is automatic ({}); press Tab/← to pick a 'select' group",
                                group.name, group.kind
                            );
                            return CuiCommand::None;
                        }
                        let Some(member) = self.highlighted_candidate() else {
                            self.status_note = "No matching candidate node".to_owned();
                            return CuiCommand::None;
                        };
                        CuiCommand::Confirm {
                            group: self.selected_group_name.clone(),
                            member,
                        }
                    }
                },
                KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::ALT) => {
                    let query_empty = self.active_query().is_empty() && !self.filter_locked;
                    if query_empty {
                        match ch {
                            'j' => {
                                self.move_down();
                                return CuiCommand::None;
                            }
                            'k' => {
                                self.move_up();
                                return CuiCommand::None;
                            }
                            't' => {
                                return self.build_probe_command();
                            }
                            '/' => {
                                self.filter_locked = true;
                                self.status_note =
                                    "Filter input locked (type any char, Backspace/Ctrl+U to clear)"
                                        .to_owned();
                                return CuiCommand::None;
                            }
                            _ => {}
                        }
                    }
                    if !ch.is_control() {
                        self.active_query_mut().push(ch);
                        self.clamp_after_filter_edit();
                    }
                    CuiCommand::None
                }
                _ => CuiCommand::None,
            }
        }

        fn clamp_after_filter_edit(&mut self) {
            match self.focus {
                CuiFocus::Groups => {
                    let groups = self.filtered_groups();
                    self.group_cursor = 0;
                    if let Some(first) = groups.first() {
                        if first != &self.selected_group_name {
                            self.selected_group_name = first.clone();
                            self.candidate_query.clear();
                            self.align_candidate_cursor_to_now();
                        }
                    }
                }
                CuiFocus::Candidates => {
                    let cands = self.filtered_candidates();
                    if self.candidate_query.is_empty() {
                        self.align_candidate_cursor_to_now();
                    } else {
                        self.candidate_cursor = 0.min(cands.len().saturating_sub(1));
                    }
                }
            }
        }

        fn build_probe_command(&mut self) -> CuiCommand {
            let url_override = self.active_group().and_then(|g| g.url.clone());
            let target = match self.focus {
                CuiFocus::Groups => self.selected_group_name.clone(),
                CuiFocus::Candidates => self
                    .highlighted_candidate()
                    .filter(|m| !matches!(m.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP"))
                    .unwrap_or_else(|| self.selected_group_name.clone()),
            };
            self.status_note = format!("Probing '{target}'...");
            CuiCommand::Probe {
                target,
                url_override,
            }
        }

        pub(crate) fn render_lines(&self, cols: u16, rows: u16) -> Vec<String> {
            let max_cols = usize::from(cols.saturating_sub(1));
            let max_rows = usize::from(rows.saturating_sub(1)).max(6);

            let mut lines = Vec::new();
            let mode_badge = format!("[{}]", self.snapshot.mode.to_ascii_uppercase());
            let focus_label = match self.focus {
                CuiFocus::Groups => "GROUPS",
                CuiFocus::Candidates => "NODES",
            };
            lines.push(truncate_to_cols(
                &format!(
                    " // CLASHNEXT  /  {focus_label}  /  {mode_badge}  /  {}  /  {} ",
                    self.snapshot.engine, self.endpoint
                ),
                max_cols,
            ));

            let groups = self.filtered_groups();
            let group_chips: Vec<String> = groups
                .iter()
                .enumerate()
                .map(|(idx, gname)| {
                    let kind = self
                        .snapshot
                        .groups
                        .get(gname)
                        .map(|g| g.kind.as_str())
                        .unwrap_or("?");
                    let now = self
                        .snapshot
                        .groups
                        .get(gname)
                        .map(|g| g.now.as_str())
                        .unwrap_or("-");
                    if gname == &self.selected_group_name {
                        let marker = if self.focus == CuiFocus::Groups && idx == self.group_cursor {
                            ">*"
                        } else {
                            "*"
                        };
                        format!("[{marker}{gname} ({kind} -> {now})]")
                    } else {
                        format!(" {gname} ({now}) ")
                    }
                })
                .collect();
            lines.push(truncate_to_cols(
                &format!("// GROUPS ({})  /  {}", groups.len(), group_chips.join(" ")),
                max_cols,
            ));

            let lock_tag = if self.filter_locked { " [LOCK]" } else { "" };
            let search_line = match self.focus {
                CuiFocus::Groups => format!("Search Groups{lock_tag}> {}_", self.group_query),
                CuiFocus::Candidates => format!(
                    "Search '{}' Nodes{lock_tag}> {}_",
                    self.selected_group_name, self.candidate_query
                ),
            };
            lines.push(truncate_to_cols(&search_line, max_cols));

            let cands = self.filtered_candidates();
            let group_now = self
                .active_group()
                .map(|g| g.now.as_str())
                .unwrap_or_default();

            let reserved = 4usize; // 3 header lines + 1 footer line
            let list_budget = (max_rows.saturating_sub(reserved) / 2).clamp(1, 14);

            if cands.is_empty() {
                lines.push(truncate_to_cols("  (no matching candidates)", max_cols));
            } else {
                let start = if self.candidate_cursor >= list_budget {
                    self.candidate_cursor + 1 - list_budget
                } else {
                    0
                };
                let end = (start + list_budget).min(cands.len());
                for (idx, member) in cands[start..end].iter().enumerate() {
                    let abs_idx = start + idx;
                    let cursor =
                        if self.focus == CuiFocus::Candidates && abs_idx == self.candidate_cursor {
                            ">"
                        } else {
                            " "
                        };
                    let active_tag = if member == group_now {
                        "[ACTIVE]"
                    } else {
                        "        "
                    };
                    let (detail, exit) = if let Some(node) = self.snapshot.nodes.get(member) {
                        format_node_metrics(node)
                    } else if let Some(sub) = self.snapshot.groups.get(member) {
                        (
                            format!("[group:{} -> {}]", sub.kind, sub.now),
                            String::new(),
                        )
                    } else {
                        ("[builtin]".to_owned(), String::new())
                    };
                    lines.push(truncate_to_cols(
                        &format!("{cursor} {active_tag} {member:<18} {detail}"),
                        max_cols,
                    ));
                    if !exit.is_empty() {
                        lines.push(truncate_to_cols(&exit, max_cols));
                    }
                }
            }

            lines.push(truncate_to_cols(&self.status_note, max_cols));
            lines
        }
    }

    fn install_panic_hook_once() {
        static HOOK_ONCE: Once = Once::new();
        HOOK_ONCE.call_once(|| {
            let prev = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                let _ = terminal::disable_raw_mode();
                let mut out = io::stdout();
                let _ = execute!(out, MoveToColumn(0), Show);
                let _ = out.flush();
                prev(info);
            }));
        });
    }

    struct RawModeGuard {
        lines_drawn: usize,
        restored: bool,
        color: bool,
    }

    impl RawModeGuard {
        fn enter() -> Result<Self, String> {
            install_panic_hook_once();
            terminal::enable_raw_mode().map_err(|e| format!("failed to enable raw mode: {e}"))?;
            let mut out = io::stdout();
            if let Err(e) = execute!(out, Hide) {
                let _ = terminal::disable_raw_mode();
                return Err(format!("failed to configure terminal cursor: {e}"));
            }
            Ok(Self {
                lines_drawn: 0,
                restored: false,
                color: std::env::var_os("NO_COLOR").is_none(),
            })
        }

        fn draw(&mut self, lines: &[String]) -> Result<(), String> {
            let mut out = io::stdout().lock();
            if self.lines_drawn > 1 {
                let up = u16::try_from(self.lines_drawn - 1).unwrap_or(u16::MAX);
                queue!(out, MoveUp(up)).map_err(|e| e.to_string())?;
            }
            queue!(out, MoveToColumn(0), Clear(ClearType::FromCursorDown))
                .map_err(|e| e.to_string())?;
            for (idx, line) in lines.iter().enumerate() {
                if idx > 0 {
                    out.write_all(b"\r\n").map_err(|e| e.to_string())?;
                }
                let focused = self.color && line.starts_with('>');
                let header = self.color && idx == 0;
                let ink = Color::Rgb {
                    r: 22,
                    g: 22,
                    b: 22,
                };
                if focused {
                    queue!(
                        out,
                        SetBackgroundColor(Color::Rgb {
                            r: 255,
                            g: 250,
                            b: 0
                        }),
                        SetForegroundColor(ink)
                    )
                    .map_err(|e| e.to_string())?;
                } else if header {
                    queue!(
                        out,
                        SetBackgroundColor(ink),
                        SetForegroundColor(Color::White)
                    )
                    .map_err(|e| e.to_string())?;
                }
                out.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
                if focused || header {
                    queue!(out, ResetColor).map_err(|e| e.to_string())?;
                }
            }
            out.flush().map_err(|e| e.to_string())?;
            self.lines_drawn = lines.len().max(1);
            Ok(())
        }

        fn restore(&mut self) {
            if self.restored {
                return;
            }
            self.restored = true;
            let mut out = io::stdout();
            if self.lines_drawn > 1 {
                let up = u16::try_from(self.lines_drawn - 1).unwrap_or(u16::MAX);
                let _ = queue!(out, MoveUp(up));
            }
            let _ = queue!(out, MoveToColumn(0), Clear(ClearType::FromCursorDown), Show);
            let _ = out.flush();
            let _ = terminal::disable_raw_mode();
        }
    }

    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            self.restore();
        }
    }

    pub(crate) fn run(args: CuiArgs) -> Result<Option<Value>, String> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(NON_TTY_CUI_HINT.into());
        }
        let client = LiveClient::from_args(&args.controller)?;
        let initial_snap = block_on_cli(client.snapshot_typed())??;
        let mut model =
            CuiModel::new(initial_snap, client.endpoint_label(), args.group.as_deref())?;

        let mut guard = RawModeGuard::enter()?;
        let timeout_ms = args.timeout_ms.clamp(50, 30_000);

        loop {
            let (cols, rows) = terminal::size().unwrap_or((100, 24));
            let lines = model.render_lines(cols, rows);
            guard.draw(&lines)?;

            if !event::poll(Duration::from_millis(200)).map_err(|e| e.to_string())? {
                continue;
            }
            let ev = event::read().map_err(|e| e.to_string())?;
            let Event::Key(key) = ev else {
                continue;
            };

            match model.handle_key(key) {
                CuiCommand::None => {}
                CuiCommand::Cancel => {
                    guard.restore();
                    if args.json {
                        return Ok(Some(json!({
                            "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                            "origin": "live_runtime",
                            "status": "cancelled",
                            "changed": false,
                        })));
                    }
                    let _ = writeln!(io::stderr(), "Cancelled (selection unchanged)");
                    return Ok(None);
                }
                CuiCommand::Probe {
                    target,
                    url_override,
                } => {
                    let (cols, rows) = terminal::size().unwrap_or((100, 24));
                    guard.draw(&model.render_lines(cols, rows))?;
                    let probe_url = url_override.as_deref().unwrap_or(&args.probe_url);
                    let probe_res = block_on_cli(async {
                        let res = client
                            .probe(
                                Some(&target),
                                probe_url,
                                args.exit_url.as_deref(),
                                timeout_ms,
                            )
                            .await;
                        let snap = client.snapshot_typed().await;
                        (res, snap)
                    })?;
                    match probe_res {
                        (Ok(_), Ok(snap)) => {
                            model.update_snapshot(
                                snap,
                                Some(format!("Probe completed for '{target}'")),
                            );
                        }
                        (Err(e), Ok(snap)) => {
                            model.update_snapshot(snap, Some(format!("Probe failed: {e}")));
                        }
                        (_, Err(e)) => {
                            model.status_note = format!("Snapshot refresh failed: {e}");
                        }
                    }
                }
                CuiCommand::Confirm { group, member } => {
                    let prev_now = model
                        .active_group()
                        .map(|g| g.now.clone())
                        .unwrap_or_default();
                    let outcome = block_on_cli(async {
                        client.select_group(&group, &member).await?;
                        client.snapshot_typed().await
                    })?;
                    match outcome {
                        Ok(updated) => {
                            let verified_now = updated
                                .groups
                                .get(&group)
                                .map(|g| g.now.clone())
                                .unwrap_or_default();
                            if verified_now != member {
                                model.update_snapshot(
                                    updated,
                                    Some(format!(
                                        "Selection mismatch: expected '{member}', runtime has '{verified_now}'"
                                    )),
                                );
                                continue;
                            }
                            guard.restore();
                            if args.json {
                                return Ok(Some(json!({
                                    "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                                    "origin": "live_runtime",
                                    "status": "ok",
                                    "group": group,
                                    "previous": prev_now,
                                    "selected": verified_now,
                                    "changed": prev_now != verified_now,
                                })));
                            }
                            write_stdout(&format!("Selected: {group} -> {verified_now}\n"))?;
                            return Ok(None);
                        }
                        Err(e) => {
                            model.status_note = format!("Selection failed: {e}");
                        }
                    }
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use cn_client::{
            CountsSnapshotV2, ExitObservation, GroupSnapshotV2, RuntimeNodeSnapshotV2,
            RuntimeSnapshotV2, TakeoverSnapshotV2, TrafficSnapshotV2,
        };
        use crossterm::event::KeyEventState;
        use std::collections::BTreeMap;

        fn key_press(code: KeyCode) -> KeyEvent {
            KeyEvent {
                code,
                modifiers: KeyModifiers::NONE,
                kind: KeyEventKind::Press,
                state: KeyEventState::NONE,
            }
        }

        fn key_release(code: KeyCode) -> KeyEvent {
            KeyEvent {
                code,
                modifiers: KeyModifiers::NONE,
                kind: KeyEventKind::Release,
                state: KeyEventState::NONE,
            }
        }

        fn sample_snapshot() -> RuntimeSnapshotV2 {
            let mut groups = BTreeMap::new();
            groups.insert(
                "GLOBAL".to_owned(),
                GroupSnapshotV2 {
                    name: "GLOBAL".to_owned(),
                    kind: "select".to_owned(),
                    now: "Main".to_owned(),
                    all: vec![
                        "Main".to_owned(),
                        "s1-alpha".to_owned(),
                        "s2-bravo".to_owned(),
                    ],
                    url: None,
                },
            );
            groups.insert(
                "Main".to_owned(),
                GroupSnapshotV2 {
                    name: "Main".to_owned(),
                    kind: "select".to_owned(),
                    now: "s1-alpha".to_owned(),
                    all: vec![
                        "s1-alpha".to_owned(),
                        "s2-bravo".to_owned(),
                        "DIRECT".to_owned(),
                    ],
                    url: Some("http://127.0.0.1:8080/generate_204".to_owned()),
                },
            );

            let mut nodes = BTreeMap::new();
            nodes.insert(
                "s1-alpha".to_owned(),
                RuntimeNodeSnapshotV2 {
                    name: "s1-alpha".to_owned(),
                    protocol: "socks5".to_owned(),
                    udp: true,
                    dialer_proxy: None,
                    active_connections: 1,
                    success_count: 12,
                    failure_count: 0,
                    healthy: true,
                    handshake_rtt_ms: Some(14),
                    probe_rtt_ms: Some(28),
                    last_rtt_ms: Some(28),
                    ewma_rtt_ms: Some(25),
                    last_error: None,
                    last_sample_unix_ms: Some(1_700_000_000_000),
                    exit_observation: Some(ExitObservation {
                        exit_ip: "198.51.100.10".to_owned(),
                        country_code: Some("SG".to_owned()),
                        asn: Some("AS13335".to_owned()),
                        observed_unix_ms: 1_700_000_000_000,
                    }),
                },
            );
            nodes.insert(
                "s2-bravo".to_owned(),
                RuntimeNodeSnapshotV2 {
                    name: "s2-bravo".to_owned(),
                    protocol: "vless".to_owned(),
                    udp: true,
                    dialer_proxy: None,
                    active_connections: 0,
                    success_count: 5,
                    failure_count: 1,
                    healthy: true,
                    handshake_rtt_ms: Some(9),
                    probe_rtt_ms: Some(19),
                    last_rtt_ms: Some(19),
                    ewma_rtt_ms: Some(18),
                    last_error: Some("tls_handshake".to_owned()),
                    last_sample_unix_ms: Some(1_700_000_000_500),
                    exit_observation: Some(ExitObservation {
                        exit_ip: "203.0.113.88".to_owned(),
                        country_code: Some("JP".to_owned()),
                        asn: Some("AS2516".to_owned()),
                        observed_unix_ms: 1_700_000_000_500,
                    }),
                },
            );

            RuntimeSnapshotV2 {
                schema_version: 2,
                origin: "live_runtime".to_owned(),
                status: "ok".to_owned(),
                sampled_unix_ms: 1_700_000_001_000,
                mode: "rule".to_owned(),
                engine: "rust-native".to_owned(),
                rule_count: 4,
                takeover: TakeoverSnapshotV2 {
                    proxy_listening: true,
                    listen_addr: Some("127.0.0.1:7890".to_owned()),
                    tun_active: false,
                    network_scope: "standard".to_owned(),
                    dns_enabled: true,
                    sniff_enabled: true,
                    fake_ip_pool: None,
                },
                traffic: TrafficSnapshotV2 {
                    up_bps: 1024,
                    down_bps: 4096,
                    bytes_uploaded: 10_000,
                    bytes_downloaded: 40_000,
                    history: Vec::new(),
                },
                counts: CountsSnapshotV2 {
                    active_connections: 1,
                    total_connections: 3,
                    direct_connections: 0,
                    proxied_connections: 3,
                    rejected_connections: 0,
                },
                groups,
                group_order: vec!["GLOBAL".to_owned(), "Main".to_owned()],
                nodes,
                connections: Vec::new(),
                events: Vec::new(),
            }
        }

        #[test]
        fn cui_model_renders_4_metrics_filters_and_confirms_without_release_duplication() {
            let mut model =
                CuiModel::new(sample_snapshot(), "ctrl://127.0.0.1:9001".into(), None).unwrap();
            assert_eq!(model.selected_group_name, "Main");
            assert_eq!(model.highlighted_candidate().as_deref(), Some("s1-alpha"));

            let rendered = model.render_lines(120, 24).join("\n");
            assert!(rendered.contains("[ACTIVE] s1-alpha"));
            assert!(rendered.contains("hs=14ms probe=28ms ewma=25ms ok/fail=12/0"));
            assert!(rendered.contains("198.51.100.10 [SG] AS13335"));
            assert!(rendered.contains("err=tls_handshake"));
            assert!(rendered.contains("203.0.113.88 [JP] AS2516"));

            // Trigger probe with 't' when query is empty
            assert_eq!(
                model.handle_key(key_press(KeyCode::Char('t'))),
                CuiCommand::Probe {
                    target: "s1-alpha".to_owned(),
                    url_override: Some("http://127.0.0.1:8080/generate_204".to_owned()),
                }
            );

            // Fuzzy filter "s2b" + Windows release events ignored
            for ch in ['s', '2', 'b'] {
                assert_eq!(
                    model.handle_key(key_press(KeyCode::Char(ch))),
                    CuiCommand::None
                );
                assert_eq!(
                    model.handle_key(key_release(KeyCode::Char(ch))),
                    CuiCommand::None
                );
            }
            assert_eq!(model.candidate_query, "s2b");
            assert_eq!(model.filtered_candidates(), vec!["s2-bravo".to_owned()]);

            assert_eq!(
                model.handle_key(key_press(KeyCode::Enter)),
                CuiCommand::Confirm {
                    group: "Main".to_owned(),
                    member: "s2-bravo".to_owned(),
                }
            );

            // Narrow width truncation never exceeds cols - 1
            for line in model.render_lines(48, 12) {
                assert!(line.chars().count() <= 47);
            }

            // Esc cancels cleanly
            assert_eq!(
                model.handle_key(key_press(KeyCode::Esc)),
                CuiCommand::Cancel
            );
        }

        #[test]
        fn cui_pane_switching_selects_other_groups() {
            let mut model =
                CuiModel::new(sample_snapshot(), "http://127.0.0.1:9090".into(), None).unwrap();
            assert_eq!(model.selected_group_name, "Main");
            model.handle_key(key_press(KeyCode::Left));
            assert_eq!(model.focus, CuiFocus::Groups);
            model.handle_key(key_press(KeyCode::Up));
            assert_eq!(model.selected_group_name, "GLOBAL");
            model.handle_key(key_press(KeyCode::Enter));
            assert_eq!(model.focus, CuiFocus::Candidates);
            assert_eq!(model.highlighted_candidate().as_deref(), Some("Main"));
        }
    }
}

#[cfg(not(target_os = "ios"))]
pub(crate) fn run(args: CuiArgs) -> Result<Option<Value>, String> {
    imp::run(args)
}
