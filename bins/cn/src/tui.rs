use crate::live_cli::ControllerArgs;
use serde_json::Value;

#[cfg_attr(target_os = "ios", allow(dead_code))]
pub(crate) const NON_TTY_TUI_HINT: &str =
    "non-interactive terminal; use 'cn status --json' or 'cn connections'";

#[derive(clap::Args, Clone, Debug)]
pub(crate) struct TuiArgs {
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Poll interval for live runtime snapshots in milliseconds.
    #[arg(long, default_value_t = 500)]
    pub refresh_ms: u64,
    /// URL used when triggering a live latency probe (`t`).
    #[arg(long, default_value = "https://www.gstatic.com/generate_204")]
    pub probe_url: String,
    /// Optional exit-IP metadata URL used when triggering a live probe (`t`).
    #[arg(long)]
    pub exit_url: Option<String>,
    /// Probe timeout in milliseconds (`t`).
    #[arg(long, default_value_t = 4000)]
    pub timeout_ms: u64,
}

#[cfg(target_os = "ios")]
pub(crate) fn run(_args: TuiArgs) -> Result<Option<Value>, String> {
    Err("interactive TUI is not supported on iOS; use controller API".into())
}

#[cfg(not(target_os = "ios"))]
mod imp {
    use super::{TuiArgs, NON_TTY_TUI_HINT};
    use crate::live_cli::{
        block_on_cli, format_age_ms, format_bytes, format_rate, sparkline, LiveClient,
    };
    use cn_client::{ConnectionSnapshotV2, RouteTraceV2, RuntimeSnapshotV2};
    use crossterm::{
        cursor::{Hide, Show},
        event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
        execute,
        terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
    };
    use ratatui::{
        backend::CrosstermBackend,
        layout::{Constraint, Direction, Layout, Rect},
        style::{Color, Modifier, Style},
        text::{Line, Span},
        widgets::{Block, Borders, List, ListItem, Paragraph, Wrap},
        Frame, Terminal,
    };
    use serde_json::Value;
    use std::{
        io::{self, IsTerminal},
        sync::Once,
        time::{Duration, Instant},
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum TuiPane {
        Home,
        Groups,
        Nodes,
        Connections,
        TraceEvents,
        Config,
        Advanced,
        Settings,
    }

    const PAGES: [(TuiPane, &str); 6] = [
        (TuiPane::Home, "首页"),
        (TuiPane::Groups, "策略"),
        (TuiPane::Connections, "连接"),
        (TuiPane::Config, "配置"),
        (TuiPane::Advanced, "高级功能"),
        (TuiPane::Settings, "设置"),
    ];

    impl TuiPane {
        fn page(self) -> usize {
            match self {
                Self::Home => 0,
                Self::Groups | Self::Nodes => 1,
                Self::Connections | Self::TraceEvents => 2,
                Self::Config => 3,
                Self::Advanced => 4,
                Self::Settings => 5,
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum ConnSort {
        Rate,
        TotalBytes,
        Age,
    }

    impl ConnSort {
        fn next(self) -> Self {
            match self {
                Self::Rate => Self::TotalBytes,
                Self::TotalBytes => Self::Age,
                Self::Age => Self::Rate,
            }
        }

        fn label(self) -> &'static str {
            match self {
                Self::Rate => "rate",
                Self::TotalBytes => "bytes",
                Self::Age => "age",
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum TuiAction {
        None,
        Quit,
        CycleMode(String),
        SelectGroup { group: String, member: String },
        ProbeTarget(String),
        CloseConnection(u64),
        TraceConnection(u64),
    }

    pub(crate) struct TuiState {
        pub snapshot: RuntimeSnapshotV2,
        pub endpoint: String,
        pub connected: bool,
        pub last_error: Option<String>,
        pub status_note: String,
        pub pane: TuiPane,
        pub group_idx: usize,
        pub node_idx: usize,
        pub conn_idx: usize,
        pub sort: ConnSort,
        pub filter_editing: bool,
        pub filter_query: String,
        pub active_trace: Option<RouteTraceV2>,
    }

    impl TuiState {
        pub(crate) fn new(snapshot: RuntimeSnapshotV2, endpoint: String) -> Self {
            let mut st = Self {
                snapshot,
                endpoint,
                connected: true,
                last_error: None,
                status_note: "Ready".to_owned(),
                pane: TuiPane::Home,
                group_idx: 0,
                node_idx: 0,
                conn_idx: 0,
                sort: ConnSort::Rate,
                filter_editing: false,
                filter_query: String::new(),
                active_trace: None,
            };
            st.clamp_indices();
            st
        }

        pub(crate) fn update_snapshot(&mut self, snap: RuntimeSnapshotV2) {
            let selected = self.filtered_connections().get(self.conn_idx).map(|c| c.id);
            self.snapshot = snap;
            self.connected = true;
            self.last_error = None;
            self.clamp_indices();
            if let Some(index) = self
                .filtered_connections()
                .iter()
                .position(|c| Some(c.id) == selected)
            {
                self.conn_idx = index;
            }
        }

        pub(crate) fn mark_disconnected(&mut self, err: String) {
            self.connected = false;
            self.last_error = Some(err);
        }

        pub(crate) fn ordered_groups(&self) -> Vec<String> {
            let mut out = Vec::new();
            for g in &self.snapshot.group_order {
                if self.snapshot.groups.contains_key(g) {
                    out.push(g.clone());
                }
            }
            for g in self.snapshot.groups.keys() {
                if !out.iter().any(|x| x == g) {
                    out.push(g.clone());
                }
            }
            out
        }

        pub(crate) fn selected_group_name(&self) -> Option<String> {
            let groups = self.ordered_groups();
            groups.get(self.group_idx).cloned()
        }

        pub(crate) fn current_candidates(&self) -> Vec<String> {
            self.selected_group_name()
                .and_then(|g| self.snapshot.groups.get(&g))
                .map(|g| g.all.clone())
                .unwrap_or_default()
        }

        pub(crate) fn filtered_connections(&self) -> Vec<ConnectionSnapshotV2> {
            let q = self.filter_query.trim().to_ascii_lowercase();
            let mut list: Vec<ConnectionSnapshotV2> = self
                .snapshot
                .connections
                .iter()
                .filter(|c| {
                    if q.is_empty() {
                        return true;
                    }
                    c.host.to_ascii_lowercase().contains(&q)
                        || c.network.to_ascii_lowercase().contains(&q)
                        || c.rule.to_ascii_lowercase().contains(&q)
                        || c.destination_ip
                            .as_deref()
                            .is_some_and(|ip| ip.to_ascii_lowercase().contains(&q))
                        || c.chains
                            .iter()
                            .any(|hop| hop.to_ascii_lowercase().contains(&q))
                })
                .cloned()
                .collect();

            list.sort_by(|a, b| match self.sort {
                ConnSort::Rate => (b.download_bps.saturating_add(b.upload_bps))
                    .cmp(&(a.download_bps.saturating_add(a.upload_bps)))
                    .then_with(|| b.download.cmp(&a.download))
                    .then_with(|| a.id.cmp(&b.id)),
                ConnSort::TotalBytes => (b.download.saturating_add(b.upload))
                    .cmp(&(a.download.saturating_add(a.upload)))
                    .then_with(|| a.id.cmp(&b.id)),
                ConnSort::Age => a.started_unix_ms.cmp(&b.started_unix_ms),
            });
            list
        }

        fn clamp_indices(&mut self) {
            let g_len = self.ordered_groups().len();
            if g_len == 0 {
                self.group_idx = 0;
            } else if self.group_idx >= g_len {
                self.group_idx = g_len - 1;
            }

            let n_len = self.current_candidates().len();
            if n_len == 0 {
                self.node_idx = 0;
            } else if self.node_idx >= n_len {
                self.node_idx = n_len - 1;
            }

            let c_len = self.filtered_connections().len();
            if c_len == 0 {
                self.conn_idx = 0;
            } else if self.conn_idx >= c_len {
                self.conn_idx = c_len - 1;
            }
        }

        pub(crate) fn handle_key(&mut self, key: KeyEvent) -> TuiAction {
            if key.kind != KeyEventKind::Press {
                return TuiAction::None;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
            {
                return TuiAction::Quit;
            }

            if self.filter_editing {
                match key.code {
                    KeyCode::Esc | KeyCode::Enter => {
                        self.filter_editing = false;
                        self.pane = TuiPane::Connections;
                    }
                    KeyCode::Backspace => {
                        self.filter_query.pop();
                        self.clamp_indices();
                    }
                    KeyCode::Char(ch) if !ch.is_control() => {
                        if self.filter_query.len() < 64 {
                            self.filter_query.push(ch);
                            self.clamp_indices();
                        }
                    }
                    _ => {}
                }
                return TuiAction::None;
            }

            match key.code {
                KeyCode::Char('q') | KeyCode::Char('Q') => TuiAction::Quit,
                KeyCode::Char(ch @ '1'..='6') => {
                    self.pane = PAGES[(ch as u8 - b'1') as usize].0;
                    TuiAction::None
                }
                KeyCode::Tab => {
                    self.pane = PAGES[(self.pane.page() + 1) % PAGES.len()].0;
                    TuiAction::None
                }
                KeyCode::Char('/') => {
                    self.filter_editing = true;
                    self.pane = TuiPane::Connections;
                    TuiAction::None
                }
                KeyCode::Char('s') | KeyCode::Char('S') if self.pane.page() == 2 => {
                    self.sort = self.sort.next();
                    self.clamp_indices();
                    self.status_note = format!("Sorted connections by {}", self.sort.label());
                    TuiAction::None
                }
                KeyCode::Char('m') | KeyCode::Char('M') => {
                    let next = match self.snapshot.mode.to_ascii_lowercase().as_str() {
                        "rule" => "global",
                        "global" => "direct",
                        _ => "rule",
                    };
                    TuiAction::CycleMode(next.to_owned())
                }
                KeyCode::Char('t' | 'T') if self.pane.page() == 2 => self.request_trace(),
                KeyCode::Char('t' | 'T') if self.pane.page() == 1 => {
                    let target = if self.pane == TuiPane::Nodes {
                        self.current_candidates()
                            .get(self.node_idx)
                            .cloned()
                            .filter(|n| !matches!(n.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP"))
                    } else {
                        None
                    }
                    .or_else(|| self.selected_group_name());
                    match target {
                        Some(t) => TuiAction::ProbeTarget(t),
                        None => TuiAction::None,
                    }
                }
                KeyCode::Char('x') | KeyCode::Char('c') if self.pane.page() == 2 => {
                    let conns = self.filtered_connections();
                    if let Some(c) = conns.get(self.conn_idx) {
                        TuiAction::CloseConnection(c.id)
                    } else {
                        TuiAction::None
                    }
                }
                KeyCode::Left | KeyCode::Char('h') => {
                    if self.pane == TuiPane::Nodes {
                        self.pane = TuiPane::Groups;
                    } else if self.pane == TuiPane::TraceEvents {
                        self.pane = TuiPane::Connections;
                    }
                    TuiAction::None
                }
                KeyCode::Right | KeyCode::Char('l') => {
                    if self.pane == TuiPane::Groups {
                        self.pane = TuiPane::Nodes;
                    } else if self.pane == TuiPane::Connections {
                        self.pane = TuiPane::TraceEvents;
                    }
                    TuiAction::None
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    match self.pane {
                        TuiPane::Groups => {
                            if self.group_idx > 0 {
                                self.group_idx -= 1;
                                self.node_idx = 0;
                                self.clamp_indices();
                            }
                        }
                        TuiPane::Nodes => {
                            if self.node_idx > 0 {
                                self.node_idx -= 1;
                            }
                        }
                        TuiPane::Connections => {
                            if self.conn_idx > 0 {
                                self.conn_idx -= 1;
                            }
                        }
                        _ => {}
                    }
                    TuiAction::None
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    match self.pane {
                        TuiPane::Groups => {
                            let max = self.ordered_groups().len().saturating_sub(1);
                            if self.group_idx < max {
                                self.group_idx += 1;
                                self.node_idx = 0;
                                self.clamp_indices();
                            }
                        }
                        TuiPane::Nodes => {
                            let max = self.current_candidates().len().saturating_sub(1);
                            if self.node_idx < max {
                                self.node_idx += 1;
                            }
                        }
                        TuiPane::Connections => {
                            let max = self.filtered_connections().len().saturating_sub(1);
                            if self.conn_idx < max {
                                self.conn_idx += 1;
                            }
                        }
                        _ => {}
                    }
                    TuiAction::None
                }
                KeyCode::Enter => match self.pane {
                    TuiPane::Groups => {
                        self.pane = TuiPane::Nodes;
                        TuiAction::None
                    }
                    TuiPane::Nodes => {
                        let Some(group) = self.selected_group_name() else {
                            return TuiAction::None;
                        };
                        let Some(member) = self.current_candidates().get(self.node_idx).cloned()
                        else {
                            return TuiAction::None;
                        };
                        TuiAction::SelectGroup { group, member }
                    }
                    TuiPane::Connections | TuiPane::TraceEvents => self.request_trace(),
                    _ => TuiAction::None,
                },
                _ => TuiAction::None,
            }
        }

        fn request_trace(&mut self) -> TuiAction {
            if let Some(c) = self.filtered_connections().get(self.conn_idx) {
                self.pane = TuiPane::TraceEvents;
                self.active_trace = None;
                TuiAction::TraceConnection(c.id)
            } else {
                TuiAction::None
            }
        }
    }

    const COMMAND: Color = Color::Rgb(22, 22, 22);
    const COMMAND_TEXT: Color = Color::Rgb(237, 237, 237);
    const SIGNAL: Color = Color::Rgb(255, 250, 0);

    fn selected_style() -> Style {
        let style = Style::default().add_modifier(Modifier::BOLD);
        if std::env::var_os("NO_COLOR").is_some() {
            style.add_modifier(Modifier::REVERSED)
        } else {
            style.fg(COMMAND).bg(SIGNAL)
        }
    }

    fn command_style() -> Style {
        if std::env::var_os("NO_COLOR").is_some() {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(COMMAND_TEXT).bg(COMMAND)
        }
    }

    pub(crate) fn draw_ui(frame: &mut Frame<'_>, state: &TuiState) {
        let area = frame.area();
        if area.width < 12 || area.height < 4 {
            let tiny = Paragraph::new(format!("cn tui [{}]", state.snapshot.mode));
            frame.render_widget(tiny, area);
            return;
        }

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(4),
                Constraint::Min(4),
                Constraint::Length(2),
            ])
            .split(area);

        let tabs: Vec<_> = PAGES
            .iter()
            .enumerate()
            .map(|(i, (_, name))| {
                let style = if i == state.pane.page() {
                    selected_style()
                } else {
                    command_style()
                };
                Span::styled(format!(" {}:{} ", i + 1, name), style)
            })
            .collect();
        frame.render_widget(
            Paragraph::new(Line::from(tabs)).style(command_style()),
            chunks[0],
        );
        render_header(frame, chunks[1], state);
        render_body(frame, chunks[2], state);
        render_footer(frame, chunks[3], state);
    }

    fn border_style(active: bool) -> Style {
        if active {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::DIM)
        }
    }

    fn render_header(frame: &mut Frame<'_>, rect: Rect, state: &TuiState) {
        let snap = &state.snapshot;
        let conn_badge = if state.connected {
            Span::styled(" CONNECTED ", command_style().add_modifier(Modifier::BOLD))
        } else {
            Span::styled(" RECONNECTING ", selected_style())
        };
        let tun_tag = if snap.takeover.tun_active {
            "TUN:ON"
        } else {
            "TUN:off"
        };
        let proxy_tag = snap.takeover.listen_addr.as_deref().unwrap_or("proxy:off");
        let dns_tag = match &snap.takeover.fake_ip_pool {
            Some(p) => format!("FakeIP:{}/{}", p.ipv4_used, p.ipv4_capacity),
            None if snap.takeover.dns_enabled => "DNS:ON".to_owned(),
            None => "DNS:off".to_owned(),
        };

        let hist_down: Vec<u64> = snap.traffic.history.iter().map(|s| s.down_bps).collect();
        let spark = sparkline(&hist_down);

        let line1 = Line::from(vec![
            conn_badge,
            Span::raw(" "),
            Span::styled(
                format!("[{}]", snap.mode.to_ascii_uppercase()),
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                " engine={} {} {} {} ",
                snap.engine, proxy_tag, tun_tag, dns_tag
            )),
            Span::styled(
                format!(
                    "UP {}  DOWN {}",
                    format_rate(snap.traffic.up_bps),
                    format_rate(snap.traffic.down_bps)
                ),
                Style::default().add_modifier(Modifier::BOLD),
            ),
        ]);

        let line2 = Line::from(format!(
            "60s {} | conns={} (direct={} proxy={} reject={}) | total ^ {} v {}",
            spark,
            snap.counts.active_connections,
            snap.counts.direct_connections,
            snap.counts.proxied_connections,
            snap.counts.rejected_connections,
            format_bytes(snap.traffic.bytes_uploaded),
            format_bytes(snap.traffic.bytes_downloaded),
        ));

        let block = Block::default()
            .title(format!(" // CLASHNEXT  /  {} ", state.endpoint))
            .borders(Borders::TOP | Borders::BOTTOM)
            .border_style(border_style(false));
        frame.render_widget(Paragraph::new(vec![line1, line2]).block(block), rect);
    }

    fn render_body(frame: &mut Frame<'_>, rect: Rect, state: &TuiState) {
        let snap = &state.snapshot;
        let (title, lines) = match state.pane {
            TuiPane::Groups | TuiPane::Nodes | TuiPane::Connections | TuiPane::TraceEvents => {
                let policy = state.pane.page() == 1;
                if rect.width >= 96 {
                    let left = if policy { 34 } else { 58 };
                    let cols = Layout::default()
                        .direction(Direction::Horizontal)
                        .constraints([
                            Constraint::Percentage(left),
                            Constraint::Percentage(100 - left),
                        ])
                        .split(rect);
                    if policy {
                        render_groups_pane(frame, cols[0], state);
                        render_nodes_pane(frame, cols[1], state);
                    } else {
                        render_connections_pane(frame, cols[0], state);
                        render_trace_events_pane(frame, cols[1], state);
                    }
                } else {
                    match state.pane {
                        TuiPane::Groups => render_groups_pane(frame, rect, state),
                        TuiPane::Nodes => render_nodes_pane(frame, rect, state),
                        TuiPane::Connections => render_connections_pane(frame, rect, state),
                        _ => render_trace_events_pane(frame, rect, state),
                    }
                }
                return;
            }
            TuiPane::Home => (
                "Runtime overview",
                vec![
                    format!("Status: {}   Engine: {}", snap.status, snap.engine),
                    format!(
                        "Active streams: {}   Total: {}",
                        snap.counts.active_connections, snap.counts.total_connections
                    ),
                    format!(
                        "Downloaded: {}   Uploaded: {}",
                        format_bytes(snap.traffic.bytes_downloaded),
                        format_bytes(snap.traffic.bytes_uploaded)
                    ),
                ],
            ),
            TuiPane::Config => (
                "Active configuration",
                vec![
                    format!("Loaded rules: {}", snap.rule_count),
                    format!(
                        "Policy groups: {}   Nodes: {}",
                        snap.groups.len(),
                        snap.nodes.len()
                    ),
                    format!("Routing mode: {}", snap.mode),
                ],
            ),
            TuiPane::Advanced => {
                let mut lines = vec![format!(
                    "DNS enabled: {}   Sniffing: {}",
                    snap.takeover.dns_enabled, snap.takeover.sniff_enabled
                )];
                if let Some(pool) = &snap.takeover.fake_ip_pool {
                    lines.push(format!(
                        "Fake-IP usage: IPv4 {}/{}   IPv6 {}/{}",
                        pool.ipv4_used, pool.ipv4_capacity, pool.ipv6_used, pool.ipv6_capacity
                    ));
                }
                lines.push(format!("Recent events: {}", snap.events.len()));
                lines.extend(
                    snap.events
                        .iter()
                        .rev()
                        .take(rect.height as usize)
                        .map(|ev| {
                            format!("#{} {:?} {} - {}", ev.seq, ev.kind, ev.subject, ev.detail)
                        }),
                );
                ("Runtime diagnostics", lines)
            }
            TuiPane::Settings => (
                "Controller settings",
                vec![
                    format!("Endpoint: {}", state.endpoint),
                    format!(
                        "Listener: {}",
                        snap.takeover.listen_addr.as_deref().unwrap_or("off")
                    ),
                    format!(
                        "Network scope: {}   TUN active: {}",
                        snap.takeover.network_scope, snap.takeover.tun_active
                    ),
                ],
            ),
        };
        frame.render_widget(
            Paragraph::new(lines.join("\n"))
                .wrap(Wrap { trim: true })
                .block(
                    Block::default()
                        .title(format!(" // {title} "))
                        .borders(Borders::TOP),
                ),
            rect,
        );
    }

    fn render_groups_pane(frame: &mut Frame<'_>, rect: Rect, state: &TuiState) {
        let groups = state.ordered_groups();
        let items: Vec<ListItem<'_>> = groups
            .iter()
            .enumerate()
            .skip(
                state
                    .group_idx
                    .saturating_sub(rect.height.saturating_sub(2) as usize),
            )
            .map(|(idx, gname)| {
                let g = state.snapshot.groups.get(gname);
                let now = g.map(|x| x.now.as_str()).unwrap_or("-");
                let kind = g.map(|x| x.kind.as_str()).unwrap_or("?");
                let prefix = if idx == state.group_idx { ">" } else { " " };
                let style = if idx == state.group_idx {
                    selected_style()
                } else {
                    Style::default()
                };
                ListItem::new(Line::styled(
                    format!("{prefix} {gname} [{kind}] -> {now}"),
                    style,
                ))
            })
            .collect();
        let block = Block::default()
            .title(format!(" // GROUPS  /  {} ", groups.len()))
            .borders(Borders::TOP)
            .border_style(border_style(state.pane == TuiPane::Groups));
        frame.render_widget(List::new(items).block(block), rect);
    }

    fn render_nodes_pane(frame: &mut Frame<'_>, rect: Rect, state: &TuiState) {
        let gname = state.selected_group_name().unwrap_or_default();
        let group_now = state
            .snapshot
            .groups
            .get(&gname)
            .map(|g| g.now.as_str())
            .unwrap_or_default();
        let cands = state.current_candidates();
        let now_ms = state.snapshot.sampled_unix_ms;
        let items: Vec<ListItem<'_>> = cands
            .iter()
            .enumerate()
            .skip(
                state
                    .node_idx
                    .saturating_sub(rect.height.saturating_sub(2) as usize),
            )
            .map(|(idx, member)| {
                let active = if member == group_now { "*" } else { " " };
                let cur = if idx == state.node_idx { ">" } else { " " };
                let detail = if let Some(n) = state.snapshot.nodes.get(member) {
                    let hs = n
                        .handshake_rtt_ms
                        .map(|v| format!("{v}ms"))
                        .unwrap_or_else(|| "-".into());
                    let pr = n
                        .probe_rtt_ms
                        .map(|v| format!("{v}ms"))
                        .unwrap_or_else(|| "-".into());
                    let ew = n
                        .ewma_rtt_ms
                        .map(|v| format!("{v}ms"))
                        .unwrap_or_else(|| "-".into());
                    let age = n
                        .last_sample_unix_ms
                        .map(|ts| format_age_ms(now_ms.saturating_sub(ts)))
                        .unwrap_or_else(|| "-".into());
                    let exit = n
                        .exit_observation
                        .as_ref()
                        .map(|e| {
                            format!(
                                " exit={}{}",
                                e.exit_ip,
                                e.country_code
                                    .as_deref()
                                    .map(|c| format!("/{c}"))
                                    .unwrap_or_default()
                            )
                        })
                        .unwrap_or_default();
                    let err = n
                        .last_error
                        .as_deref()
                        .map(|e| format!(" err={e}"))
                        .unwrap_or_default();
                    format!(
                        "{} hs={} http={} ewma={} ok/fail={}/{} age={}{}{}",
                        n.protocol, hs, pr, ew, n.success_count, n.failure_count, age, err, exit
                    )
                } else {
                    "policy/builtin".to_owned()
                };
                let style = if idx == state.node_idx {
                    selected_style()
                } else if member == group_now {
                    Style::default().add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(Line::styled(
                    format!("{cur}{active} {member:<16} {detail}"),
                    style,
                ))
            })
            .collect();
        let block = Block::default()
            .title(format!(" // NODES  /  {gname}  /  {} ", cands.len()))
            .borders(Borders::TOP)
            .border_style(border_style(state.pane == TuiPane::Nodes));
        frame.render_widget(List::new(items).block(block), rect);
    }

    fn render_connections_pane(frame: &mut Frame<'_>, rect: Rect, state: &TuiState) {
        let conns = state.filtered_connections();
        let items: Vec<ListItem<'_>> = conns
            .iter()
            .enumerate()
            .skip(
                state
                    .conn_idx
                    .saturating_sub(rect.height.saturating_sub(3) as usize),
            )
            .map(|(idx, c)| {
                let cur = if idx == state.conn_idx { ">" } else { " " };
                let chain = if c.chains.is_empty() {
                    "-".to_owned()
                } else {
                    c.chains.join("->")
                };
                let line = format!(
                    "{cur} #{} {}:{} [{}] {} -> {} | v {} ({})",
                    c.id,
                    c.host,
                    c.destination_port,
                    c.network,
                    c.rule,
                    chain,
                    format_rate(c.download_bps),
                    format_bytes(c.download),
                );
                let style = if idx == state.conn_idx {
                    selected_style()
                } else {
                    Style::default()
                };
                ListItem::new(Line::styled(line, style))
            })
            .collect();
        let filter_label = if state.filter_editing {
            format!("filter='{}|'", state.filter_query)
        } else if state.filter_query.is_empty() {
            "filter=*".to_owned()
        } else {
            format!("filter='{}'", state.filter_query)
        };
        let block = Block::default()
            .title(format!(
                " // CONNECTIONS  /  {}  /  sort={}  /  {} ",
                conns.len(),
                state.sort.label(),
                filter_label
            ))
            .borders(Borders::TOP)
            .border_style(border_style(state.pane == TuiPane::Connections));
        frame.render_widget(List::new(items).block(block), rect);
    }

    fn render_trace_events_pane(frame: &mut Frame<'_>, rect: Rect, state: &TuiState) {
        let mut lines: Vec<Line<'_>> = Vec::new();
        let conns = state.filtered_connections();
        let selected = conns.get(state.conn_idx);
        if let Some(c) = selected {
            let leaf = c.chains.first();
            lines.push(Line::from(format!(
                "Route #{}  {}:{}",
                c.id, c.host, c.destination_port
            )));
            lines.push(Line::from(format!(
                "Matched rule: {}  index={}",
                c.rule,
                c.rule_index
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| "-".into())
            )));
            lines.push(Line::from(format!(
                "Actual outbound: {}",
                leaf.map(String::as_str).unwrap_or("-")
            )));
            let observation = leaf
                .and_then(|n| state.snapshot.nodes.get(n))
                .and_then(|n| n.exit_observation.as_ref());
            lines.push(Line::from(match observation {
                Some(obs) => format!(
                    "Latest node probe: {}  ASN {}  @{}",
                    obs.exit_ip,
                    obs.asn.as_deref().unwrap_or("-"),
                    obs.observed_unix_ms
                ),
                None => "Latest node probe: unavailable".to_owned(),
            }));
        } else {
            lines.push(Line::from("No matching connection"));
        }
        if let Some(tr) = state.active_trace.as_ref().filter(|tr| {
            selected.is_some_and(|c| tr.input.as_ref().and_then(|i| i.connection_id) == Some(c.id))
        }) {
            lines.push(Line::styled(
                format!("[OBSERVED {}] Route Trace", tr.origin),
                Style::default().add_modifier(Modifier::BOLD),
            ));
            if let Some(inp) = &tr.input {
                lines.push(Line::from(format!(
                    "target={} port={} net={} id={:?}",
                    inp.target,
                    inp.port.unwrap_or(0),
                    inp.network,
                    inp.connection_id
                )));
            }
            if let Some(dns) = &tr.dns_step {
                lines.push(Line::from(format!(
                    "dns: {} ip={}",
                    dns.status,
                    dns.resolved_ip.as_deref().unwrap_or("-")
                )));
            }
            if let Some(rule) = &tr.rule_step {
                lines.push(Line::from(format!(
                    "rule: {} idx={:?} {:?} -> {:?}",
                    rule.status, rule.rule_index, rule.kind, rule.target
                )));
            }
            for gh in &tr.group_hops {
                lines.push(Line::from(format!(
                    "group: {} ({}) -> {}",
                    gh.group, gh.kind, gh.selected
                )));
            }
            for oh in &tr.outbound_chain {
                lines.push(Line::from(format!("hop: {} ({})", oh.node, oh.protocol)));
            }
            lines.push(Line::from(format!(
                "final: {}",
                tr.final_action.as_deref().unwrap_or("-")
            )));
        } else if selected.is_some() {
            lines.push(Line::from("[t/Enter] Load route trace"));
        }

        let block = Block::default()
            .title(" // Route inspector ")
            .borders(Borders::TOP)
            .border_style(border_style(state.pane == TuiPane::TraceEvents));
        frame.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: true }).block(block),
            rect,
        );
    }

    fn render_footer(frame: &mut Frame<'_>, rect: Rect, state: &TuiState) {
        let note = match &state.last_error {
            Some(err) => format!("RECONNECTING ({err})"),
            None => state.status_note.clone(),
        };
        let keys = match state.pane.page() {
            1 => " [h/l]Focus [j/k]Move [Enter]Select [t]Probe",
            2 => " [/]Filter [j/k]Move [h/l]Focus [s]Sort [t]Trace [x]Close",
            _ => "",
        };
        let text = format!(" [1-6/Tab]Page [m]Mode [q]Quit{keys}\n {note}");
        frame.render_widget(Paragraph::new(text).style(command_style()), rect);
    }

    struct TerminalGuard {
        active: bool,
    }

    impl TerminalGuard {
        fn enter() -> Result<Self, String> {
            static PANIC_HOOK: Once = Once::new();
            PANIC_HOOK.call_once(|| {
                let prev = std::panic::take_hook();
                std::panic::set_hook(Box::new(move |info| {
                    let _ = terminal::disable_raw_mode();
                    let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
                    prev(info);
                }));
            });
            terminal::enable_raw_mode().map_err(|e| format!("cannot enable raw mode: {e}"))?;
            if let Err(e) = execute!(io::stdout(), EnterAlternateScreen, Hide) {
                let _ = terminal::disable_raw_mode();
                return Err(format!("cannot enter alternate screen: {e}"));
            }
            Ok(Self { active: true })
        }

        fn restore(&mut self) {
            if self.active {
                self.active = false;
                let _ = terminal::disable_raw_mode();
                let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
                let _ = io::Write::flush(&mut io::stdout());
            }
        }
    }

    impl Drop for TerminalGuard {
        fn drop(&mut self) {
            self.restore();
        }
    }

    pub(crate) fn run(args: TuiArgs) -> Result<Option<Value>, String> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(NON_TTY_TUI_HINT.to_owned());
        }
        let client = LiveClient::from_args(&args.controller)?;
        fn exec_cli<T, F: std::future::Future<Output = Result<T, String>>>(
            fut: F,
        ) -> Result<T, String> {
            block_on_cli(fut)?
        }

        let initial = exec_cli(client.snapshot_typed())?;

        let mut guard = TerminalGuard::enter()?;
        let backend = CrosstermBackend::new(io::stdout());
        let mut terminal =
            Terminal::new(backend).map_err(|e| format!("cannot initialize TUI backend: {e}"))?;
        let _ = terminal.clear();

        let mut state = TuiState::new(initial, client.endpoint_label());
        let refresh = Duration::from_millis(args.refresh_ms.clamp(100, 10_000));
        let mut next_tick = Instant::now() + refresh;

        loop {
            terminal
                .draw(|f| draw_ui(f, &state))
                .map_err(|e| format!("TUI draw error: {e}"))?;

            let timeout = next_tick.saturating_duration_since(Instant::now());
            if event::poll(timeout).map_err(|e| format!("TUI event poll error: {e}"))? {
                match event::read().map_err(|e| format!("TUI event read error: {e}"))? {
                    Event::Key(key) => match state.handle_key(key) {
                        TuiAction::None => {}
                        TuiAction::Quit => break,
                        TuiAction::CycleMode(mode) => match exec_cli(client.set_mode(&mode)) {
                            Ok(()) => {
                                state.status_note = format!("Mode -> {mode}");
                                if let Ok(s) = exec_cli(client.snapshot_typed()) {
                                    state.update_snapshot(s);
                                }
                            }
                            Err(e) => state.status_note = format!("Mode switch failed: {e}"),
                        },
                        TuiAction::SelectGroup { group, member } => {
                            match exec_cli(client.select_group(&group, &member)) {
                                Ok(()) => {
                                    state.status_note = format!("Selected {group} -> {member}");
                                    if let Ok(s) = exec_cli(client.snapshot_typed()) {
                                        state.update_snapshot(s);
                                    }
                                }
                                Err(e) => state.status_note = format!("Select failed: {e}"),
                            }
                        }
                        TuiAction::ProbeTarget(target) => {
                            let res = exec_cli(client.probe(
                                Some(&target),
                                &args.probe_url,
                                args.exit_url.as_deref(),
                                args.timeout_ms,
                            ));
                            match res {
                                Ok(_) => {
                                    state.status_note = format!("Probed {target}");
                                    if let Ok(s) = exec_cli(client.snapshot_typed()) {
                                        state.update_snapshot(s);
                                    }
                                }
                                Err(e) => state.status_note = format!("Probe failed: {e}"),
                            }
                        }
                        TuiAction::CloseConnection(id) => {
                            match exec_cli(client.close_connection(id)) {
                                Ok(()) => {
                                    state.status_note = format!("Closed connection #{id}");
                                    if let Ok(s) = exec_cli(client.snapshot_typed()) {
                                        state.update_snapshot(s);
                                    }
                                }
                                Err(e) => state.status_note = format!("Close failed: {e}"),
                            }
                        }
                        TuiAction::TraceConnection(id) => {
                            match exec_cli(client.trace_typed(
                                None,
                                None,
                                None,
                                None,
                                None,
                                Some(id),
                            )) {
                                Ok(tr) => {
                                    if let Some(err) = &tr.error {
                                        state.status_note =
                                            format!("Trace failed: {}", err.category);
                                        continue;
                                    }
                                    state.active_trace = Some(tr);
                                    state.status_note = format!("Loaded live trace for #{id}");
                                }
                                Err(e) => state.status_note = format!("Trace failed: {e}"),
                            }
                        }
                    },
                    Event::Resize(_, _) => {}
                    _ => {}
                }
            }

            if Instant::now() >= next_tick {
                match exec_cli(client.snapshot_with_timeout(Duration::from_millis(800))) {
                    Ok(snap) => state.update_snapshot(snap),
                    Err(err) => state.mark_disconnected(err),
                }
                next_tick = Instant::now() + refresh;
            }
        }

        guard.restore();
        Ok(None)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use cn_client::{
            CountsSnapshotV2, GroupSnapshotV2, RuntimeNodeSnapshotV2, TakeoverSnapshotV2,
            TrafficSnapshotV2,
        };
        use ratatui::backend::TestBackend;
        use std::collections::BTreeMap;

        fn fixture_snapshot() -> RuntimeSnapshotV2 {
            let mut groups = BTreeMap::new();
            groups.insert(
                "Main".to_owned(),
                GroupSnapshotV2 {
                    name: "Main".to_owned(),
                    kind: "select".to_owned(),
                    now: "s1".to_owned(),
                    all: vec!["s1".to_owned(), "s2".to_owned()],
                    url: None,
                },
            );
            let mut nodes = BTreeMap::new();
            nodes.insert(
                "s1".to_owned(),
                RuntimeNodeSnapshotV2 {
                    name: "s1".to_owned(),
                    protocol: "socks5".to_owned(),
                    udp: true,
                    dialer_proxy: None,
                    active_connections: 1,
                    success_count: 5,
                    failure_count: 0,
                    healthy: true,
                    handshake_rtt_ms: Some(12),
                    probe_rtt_ms: Some(25),
                    last_rtt_ms: Some(25),
                    ewma_rtt_ms: Some(24),
                    last_error: None,
                    last_sample_unix_ms: Some(9_000),
                    exit_observation: None,
                },
            );
            RuntimeSnapshotV2 {
                schema_version: 2,
                origin: "live_runtime".to_owned(),
                status: "ok".to_owned(),
                sampled_unix_ms: 10_000,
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
                    down_bps: 20480,
                    bytes_uploaded: 4096,
                    bytes_downloaded: 81920,
                    history: Vec::new(),
                },
                counts: CountsSnapshotV2 {
                    active_connections: 2,
                    total_connections: 2,
                    direct_connections: 0,
                    proxied_connections: 2,
                    rejected_connections: 0,
                },
                groups,
                group_order: vec!["Main".to_owned()],
                nodes,
                connections: vec![
                    ConnectionSnapshotV2 {
                        id: 1,
                        started_unix_ms: 8_000,
                        network: "tcp".to_owned(),
                        source_port: 50001,
                        destination_ip: Some("127.0.0.1".to_owned()),
                        destination_port: 443,
                        host: "idle.example".to_owned(),
                        rule: "MATCH".to_owned(),
                        rule_index: Some(1),
                        rule_kind: Some("MATCH".to_owned()),
                        dns_status: None,
                        chains: vec!["Main".to_owned(), "s1".to_owned()],
                        upload: 100,
                        download: 200,
                        upload_bps: 10,
                        download_bps: 20,
                    },
                    ConnectionSnapshotV2 {
                        id: 2,
                        started_unix_ms: 9_000,
                        network: "tcp".to_owned(),
                        source_port: 50002,
                        destination_ip: Some("127.0.0.1".to_owned()),
                        destination_port: 443,
                        host: "peak-mirror.example".to_owned(),
                        rule: "DOMAIN".to_owned(),
                        rule_index: Some(0),
                        rule_kind: Some("DOMAIN".to_owned()),
                        dns_status: None,
                        chains: vec!["Main".to_owned(), "s1".to_owned()],
                        upload: 1000,
                        download: 50_000,
                        upload_bps: 500,
                        download_bps: 20_000,
                    },
                ],
                events: Vec::new(),
            }
        }

        fn press(code: KeyCode) -> KeyEvent {
            KeyEvent::new(code, KeyModifiers::NONE)
        }

        #[test]
        fn tui_renders_wide_narrow_and_tiny_sizes_sorts_peak_filters_and_reconnects() {
            let mut state = TuiState::new(fixture_snapshot(), "ctrl://127.0.0.1:9000".to_owned());
            // Peak bandwidth connection (#2) sorts first by default
            assert_eq!(state.filtered_connections()[0].id, 2);

            for (w, h) in [(120, 36), (64, 20), (8, 2)] {
                let backend = TestBackend::new(w, h);
                let mut term = Terminal::new(backend).unwrap();
                term.draw(|f| draw_ui(f, &state)).unwrap();
            }

            // Filter `/` narrows connections to `idle`
            state.handle_key(press(KeyCode::Char('/')));
            for ch in ['i', 'd', 'l', 'e'] {
                state.handle_key(press(KeyCode::Char(ch)));
            }
            state.handle_key(press(KeyCode::Enter));
            assert_eq!(state.filtered_connections().len(), 1);
            assert_eq!(state.filtered_connections()[0].host, "idle.example");

            // Enter on connection requests live trace
            assert_eq!(
                state.handle_key(press(KeyCode::Enter)),
                TuiAction::TraceConnection(1)
            );

            // Disconnect banner renders cleanly
            state.mark_disconnected("socket closed".to_owned());
            let backend = TestBackend::new(100, 28);
            let mut term = Terminal::new(backend).unwrap();
            term.draw(|f| draw_ui(f, &state)).unwrap();
            let screen: String = term
                .backend()
                .buffer()
                .content
                .iter()
                .map(|cell| cell.symbol())
                .collect();
            assert!(screen.contains("RECONNECTING"));
        }
    }
}

#[cfg(not(target_os = "ios"))]
pub(crate) fn run(args: TuiArgs) -> Result<Option<Value>, String> {
    imp::run(args)
}
