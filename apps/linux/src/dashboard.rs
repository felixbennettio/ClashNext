use crate::{desktop, listener::Listener, profile, service};
use cn_client::RuntimeSnapshotV2;
use cn_dataplane::runtime::ProxyRuntime;
use cn_ir::model::RoutingMode;
use iced::widget::{column, container, row, scrollable, text, Column};
use iced::{Element, Font, Length, Size, Task};
#[path = "dashboard_ui.rs"]
mod ui;
use std::{path::PathBuf, sync::Arc, time::Duration};
use ui::{action, caption, empty, figure, heading, input, panel, record, title, Tone, CJK};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Page {
    Status,
    Routing,
    Connections,
    Profile,
    Advanced,
    Settings,
}

const PAGES: [(Page, &str, &str); 6] = [
    (Page::Status, "OVERVIEW", "首页"),
    (Page::Routing, "ROUTING", "策略"),
    (Page::Connections, "CONNECTIONS", "连接"),
    (Page::Profile, "PROFILES", "配置"),
    (Page::Advanced, "ADVANCED", "高级功能"),
    (Page::Settings, "SETTINGS", "设置"),
];
type Source = (&'static str, Arc<Vec<u8>>);
#[derive(Debug, Clone, Copy, PartialEq)]
enum Appearance {
    System,
    Light,
    Dark,
}

impl Appearance {
    fn path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".config")))?;
        Some(base.join("clashnext").join("appearance"))
    }

    fn load() -> Self {
        let value = Self::path().and_then(|p| std::fs::read_to_string(p).ok());
        match value.as_deref().map(str::trim) {
            Some("dark") => Self::Dark,
            Some("light") => Self::Light,
            _ => Self::System,
        }
    }

    fn save(self) -> std::io::Result<()> {
        if let Some(path) = Self::path() {
            std::fs::create_dir_all(path.parent().expect("appearance has a parent"))?;
            let value = match self {
                Self::Dark => "dark",
                Self::Light => "light",
                Self::System => "system",
            };
            std::fs::write(path, value)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
enum Message {
    Page(Page),
    Focus(bool),
    Tick,
    Theme(Appearance),
    SystemDark(bool),
    Listener(bool),
    Search(String),
    Sort,
    Mode(RoutingMode),
    ToggleGroup(String),
    Select(String, String),
    Target(String),
    Trace(Option<u64>),
    Path(String),
    Profile(bool),
    Preview(Result<(Source, String), String>),
    Applied(Result<Source, String>),
    ProbeUrl(String),
    ExitUrl(String),
    Probe(Option<String>),
    Doctor,
    DoctorDone(String),
    ProbeDone(String),
    Service(service::Action),
    ServiceDone(String),
}

struct Dashboard {
    runtime: Arc<ProxyRuntime>,
    sample: RuntimeSnapshotV2,
    appearance: Appearance,
    system_dark: bool,
    appearance_note: &'static str,
    listener: Listener,
    tray: desktop::Tray,
    ticks: u8,
    source: Source,
    preview: Option<Source>,
    search: String,
    sort: bool,
    expanded_group: Option<String>,
    page: Page,
    path: String,
    target: String,
    trace: String,
    doctor: String,
    checking: bool,
    profile_report: String,
    reading: bool,
    probe_url: String,
    exit_url: String,
    probing: bool,
    routing_note: String,
    service_state: String,
    service_busy: bool,
}

pub fn run(
    runtime: Arc<ProxyRuntime>,
    listener: Listener,
    path: Option<PathBuf>,
    source: Source,
    dark: bool,
) -> iced::Result {
    iced::application("ClashNext", Dashboard::update, Dashboard::view)
        .default_font(CJK)
        .window(iced::window::Settings {
            size: Size::new(1160.0, 760.0),
            min_size: Some(Size::new(720.0, 520.0)),
            ..Default::default()
        })
        .theme(|state: &Dashboard| ui::theme(state.dark()))
        .subscription(|_| subscriptions())
        .run_with(move || {
            let state = Dashboard {
                sample: runtime.snapshot_v2_typed(false),
                runtime,
                listener,
                source,
                preview: None,
                search: String::new(),
                sort: false,
                expanded_group: None,
                appearance: if dark {
                    Appearance::Dark
                } else {
                    Appearance::load()
                },
                system_dark: false,
                appearance_note: "",
                tray: desktop::Tray::start(),
                ticks: 0,
                page: Page::Status,
                path: path
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                target: String::new(),
                trace: String::new(),
                doctor: String::new(),
                checking: false,
                profile_report: String::new(),
                reading: false,
                probe_url: String::new(),
                exit_url: String::new(),
                probing: false,
                routing_note: String::new(),
                service_state: "等待查询".into(),
                service_busy: false,
            };
            (
                state,
                Task::perform(desktop::system_dark(), Message::SystemDark),
            )
        })
}

impl Dashboard {
    fn dark(&self) -> bool {
        self.appearance == Appearance::Dark
            || self.appearance == Appearance::System && self.system_dark
    }

    fn tick(&mut self) -> Task<Message> {
        self.sample = self.runtime.snapshot_v2_typed(false);
        self.ticks = (self.ticks + 1) % 10;
        let mut jobs = Vec::new();
        if self.ticks == 1 {
            if !self.service_busy {
                jobs.push(self.update(Message::Service(service::Action::Status)));
            }
            if self.appearance == Appearance::System {
                jobs.push(Task::perform(desktop::system_dark(), Message::SystemDark));
            }
        }
        self.tray.publish(format!(
            "ClashNext · {} · {} · systemd {}",
            self.listener_label(),
            self.sample.mode,
            self.service_state
        ));
        while let Ok(key) = self.tray.actions.try_recv() {
            let action = match key.as_str() {
                "quit" => return iced::exit(),
                "rule" => Some(Message::Mode(RoutingMode::Rule)),
                "direct" => Some(Message::Mode(RoutingMode::Direct)),
                "global" => Some(Message::Mode(RoutingMode::Global)),
                "core" => Some(Message::Listener(!self.listener_running())),
                "start" => Some(Message::Service(service::Action::Start)),
                "stop" => Some(Message::Service(service::Action::Stop)),
                key => {
                    jobs.push(iced::window::get_latest().and_then(|id| {
                        Task::batch([
                            iced::window::minimize(id, false),
                            iced::window::gain_focus(id),
                        ])
                    }));
                    key.parse::<usize>()
                        .ok()
                        .and_then(|i| PAGES.get(i))
                        .map(|p| Message::Page(p.0))
                }
            };
            if let Some(action) = action {
                jobs.push(self.update(action));
            }
        }
        Task::batch(jobs)
    }
    fn listener_label(&self) -> String {
        match &*self.listener.state.borrow() {
            Ok(Some(addr)) => addr.to_string(),
            Ok(None) => "已停止".into(),
            Err(e) => format!("监听失败 · {e}"),
        }
    }
    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Tick => return self.tick(),
            Message::Focus(true) => return iced::widget::focus_previous(),
            Message::Focus(false) => return iced::widget::focus_next(),
            Message::Page(page) => {
                if self.page != page {
                    self.trace.clear();
                }
                self.page = page;
                if page == Page::Settings && !self.service_busy {
                    return self.update(Message::Service(service::Action::Status));
                }
            }
            Message::Theme(choice) => {
                self.appearance = choice;
                self.appearance_note = if choice.save().is_err() {
                    "本次主题已应用，无法保存偏好。"
                } else {
                    ""
                };
                if choice == Appearance::System {
                    return Task::perform(desktop::system_dark(), Message::SystemDark);
                }
            }
            Message::SystemDark(dark) => self.system_dark = dark,
            Message::Listener(enable) => {
                let _ = self.listener.commands.try_send(enable);
            }
            Message::Doctor if !self.checking && !self.path.is_empty() => {
                self.checking = true;
                let path = PathBuf::from(&self.path);
                return Task::perform(
                    async move {
                        let mut cmd = tokio::process::Command::new("cn");
                        cmd.args(["doctor", "--format", profile::format(&path), "--profile"])
                            .arg(path)
                            .kill_on_drop(true);
                        match tokio::time::timeout(Duration::from_secs(30), cmd.output()).await {
                            Ok(Ok(out)) if out.status.success() => {
                                String::from_utf8_lossy(&out.stdout[..out.stdout.len().min(16384)])
                                    .into_owned()
                            }
                            Ok(Ok(out)) => format!("cn doctor 返回 {}", out.status),
                            Ok(Err(e)) => format!("无法启动 cn doctor · {e}"),
                            Err(_) => "cn doctor 超时".into(),
                        }
                    },
                    Message::DoctorDone,
                );
            }
            Message::DoctorDone(report) => {
                self.checking = false;
                self.doctor = report;
            }
            Message::Search(query) => self.search = query,
            Message::Sort => self.sort = !self.sort,
            Message::Mode(mode) => {
                self.runtime.set_routing_mode(mode);
                self.sample = self.runtime.snapshot_v2_typed(false);
            }
            Message::ToggleGroup(group) => {
                self.expanded_group =
                    (self.expanded_group.as_deref() != Some(group.as_str())).then_some(group);
            }
            Message::Select(group, member) => {
                self.routing_note = match self.runtime.select_group(&group, &member) {
                    Ok(()) => {
                        self.expanded_group = None;
                        format!("{group} → {member}")
                    }
                    Err(_) => "无法切换到此成员。".into(),
                };
                self.sample = self.runtime.snapshot_v2_typed(false);
            }
            Message::Target(target) => self.target = target,
            Message::Trace(id) => {
                let report = self.runtime.trace_live(
                    &self.target,
                    self.target.parse().ok(),
                    None,
                    Some("tcp"),
                    None,
                    id,
                );
                self.trace = serde_json::to_string_pretty(&report).unwrap_or_default();
            }
            Message::Path(path) if !self.reading => {
                self.path = path;
                self.preview = None;
                self.profile_report.clear();
            }
            Message::Profile(false) if !self.reading => {
                self.reading = true;
                self.preview = None;
                let path = PathBuf::from(&self.path);
                let old = self.source.clone();
                let target = self.target.clone();
                return Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let bytes = profile::read(&path)?;
                            let fmt = profile::format(&path);
                            let ir = profile::parse(fmt, &bytes)?;
                            let estimate =
                                cn_rules::RuleCatalog::from_profile(&ir, None, None, None)
                                    .ok()
                                    .and_then(|catalog| {
                                        cn_rules::RuleTable::compile_profile(&ir, &catalog).ok()
                                    })
                                    .map(|table| format!("{} B", table.as_cnrb_bytes().len()))
                                    .unwrap_or_else(|| "无法估算".into());
                            let targets: Vec<_> =
                                (!target.is_empty()).then_some(target).into_iter().collect();
                            let diff =
                                cn_client::v2::diff_profiles(old.0, &old.1, fmt, &bytes, &targets);
                            if diff["status"] == "error" {
                                return Err("差异分析失败".to_string());
                            }
                            Ok((
                                (fmt, Arc::new(bytes)),
                                format!(
                                    "{fmt} · CNRB 映像预估 {estimate}\n{}",
                                    serde_json::to_string_pretty(&diff)
                                        .map_err(|e| e.to_string())?
                                ),
                            ))
                        })
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()))
                    },
                    Message::Preview,
                );
            }
            Message::Preview(result) => {
                self.reading = false;
                self.profile_report = match result {
                    Ok((source, report)) => {
                        self.preview = Some(source);
                        report
                    }
                    Err(e) => e,
                };
            }
            Message::Profile(true) if !self.reading => {
                if let Some(source) = self.preview.take() {
                    self.reading = true;
                    let runtime = self.runtime.clone();
                    return Task::perform(
                        async move {
                            tokio::task::spawn_blocking(move || {
                                let ir = profile::parse(source.0, &source.1)?;
                                runtime.reload_profile(&ir).map_err(|_| "内核拒绝配置")?;
                                Ok(source)
                            })
                            .await
                            .unwrap_or_else(|e| Err(e.to_string()))
                        },
                        Message::Applied,
                    );
                }
            }
            Message::Applied(result) => {
                self.reading = false;
                self.profile_report = match result {
                    Ok(source) => {
                        self.source = source;
                        "已应用预览的配置".into()
                    }
                    Err(e) => e,
                };
                self.trace.clear();
            }
            Message::ProbeUrl(url) => self.probe_url = url,
            Message::ExitUrl(url) => self.exit_url = url,
            Message::Probe(node) if !self.probing => {
                self.probing = true;
                let nodes: Vec<_> = node
                    .map(|n| vec![n])
                    .unwrap_or_else(|| self.sample.nodes.keys().cloned().collect());
                self.routing_note = format!("正在测量 {} 个节点…", nodes.len());
                let (runtime, url, exit) = (
                    self.runtime.clone(),
                    self.probe_url.clone(),
                    self.exit_url.clone(),
                );
                return Task::perform(
                    async move {
                        let mut success = 0;
                        let total = nodes.len();
                        for node in nodes {
                            if runtime
                                .probe_target_detailed(
                                    &node,
                                    &url,
                                    (!exit.is_empty()).then_some(exit.as_str()),
                                    Duration::from_secs(10),
                                )
                                .await
                                .is_ok()
                            {
                                success += 1;
                            }
                        }
                        format!("测量完成 · 成功 {success} / {total}")
                    },
                    Message::ProbeDone,
                );
            }
            Message::ProbeDone(result) => {
                self.probing = false;
                self.routing_note = result;
                self.sample = self.runtime.snapshot_v2_typed(false);
            }
            Message::Service(action) if !self.service_busy => {
                self.service_busy = true;
                return Task::perform(service::control(action), Message::ServiceDone);
            }
            Message::ServiceDone(result) => {
                self.service_state = result;
                self.service_busy = false;
            }
            _ => {}
        }
        Task::none()
    }

    fn view(&self) -> Element<'_, Message> {
        let command = container(
            row![
                column![
                    ui::command_label("LOCAL PROXY"),
                    title("ClashNext", 21).color(ui::COMMAND_INK)
                ]
                .spacing(2)
                .width(Length::Fill),
                text(self.sample.engine.as_str())
                    .size(13)
                    .color(ui::COMMAND_INK)
            ]
            .align_y(iced::Alignment::Center),
        )
        .width(Length::Fill)
        .center_y(58)
        .padding([6, 18])
        .style(ui::command);

        let mut nav = column![].spacing(10).padding(12).width(192);
        for (page, english, chinese) in PAGES {
            nav = nav.push(ui::destination(
                english,
                chinese,
                self.page == page,
                Message::Page(page),
            ));
        }
        let rail = container(nav).height(Length::Fill).style(ui::command);
        let (_, english, chinese) = PAGES
            .iter()
            .find(|(page, _, _)| *page == self.page)
            .unwrap();
        let page = match self.page {
            Page::Status => self.status(),
            Page::Routing => self.routing(),
            Page::Connections => self.connections(),
            Page::Profile => self.profile(),
            Page::Settings => self.service(),
            Page::Advanced => self.advanced(),
        };
        let body = scrollable(
            column![heading(english, chinese, 32), page]
                .spacing(16)
                .padding(20),
        )
        .width(Length::Fill)
        .height(Length::Fill);

        container(column![command, row![rail, body]])
            .width(Length::Fill)
            .height(Length::Fill)
            .style(ui::surface)
            .into()
    }

    fn status(&self) -> Column<'_, Message> {
        let s = &self.sample;
        let traffic = &s.traffic;
        let running = self.listener_running();
        let state = match &*self.listener.state.borrow() {
            Ok(Some(_)) => "本地核心运行中",
            Ok(None) => "本地核心已停止",
            Err(_) => "本地核心监听失败",
        };
        let mode = s.mode.to_ascii_uppercase();
        let route_summary = s
            .connections
            .iter()
            .max_by_key(|c| c.started_unix_ms)
            .filter(|c| !c.chains.is_empty())
            .map(|c| format!("最近活动连接的路由 / {}", c.chains.join(" → ")))
            .unwrap_or_else(|| "有活动连接时将在此显示最近的路由。".to_owned());
        let core = panel(column![
            row![
                column![
                    heading("RUNTIME", state, 28),
                    caption(self.listener_label())
                ]
                .spacing(6)
                .width(Length::Fill),
                action(
                    if running {
                        "停止核心"
                    } else {
                        "启动核心"
                    },
                    Tone::Primary,
                    Some(Message::Listener(!running))
                )
            ]
            .spacing(12)
            .align_y(iced::Alignment::Center),
            record(
                row![
                    column![caption("路由模式"), figure(mode).size(26)]
                        .width(Length::FillPortion(2)),
                    column![
                        caption("活动连接"),
                        figure(s.counts.active_connections.to_string()).size(26)
                    ]
                    .width(Length::Fill),
                    column![caption("规则"), figure(s.rule_count.to_string()).size(26)]
                        .width(Length::Fill),
                ]
                .spacing(10)
            ),
            caption(route_summary),
        ]);

        let flow = panel(column![
            heading("THROUGHPUT", "实时速率", 20),
            figure(format!(
                "↑ {} B/s / ↓ {} B/s",
                traffic.up_bps, traffic.down_bps
            ))
            .size(24),
            if traffic.history.len() < 2 {
                empty("有足够的采样后将在此显示速率。")
            } else {
                record(
                    column![
                        caption("上传"),
                        figure(spark(traffic.history.iter().map(|p| p.up_bps))),
                        caption("下载"),
                        figure(spark(traffic.history.iter().map(|p| p.down_bps))),
                    ]
                    .spacing(4),
                )
            },
            caption(format!(
                "已上传 {} B / 已下载 {} B",
                traffic.bytes_uploaded, traffic.bytes_downloaded
            ))
        ]);
        let takeover = panel(column![
            heading("NETWORK TAKEOVER", "接管方式", 20),
            record(column![title("系统代理", 15), caption("由桌面网络设置管理")].spacing(4)),
            record(caption(format!(
                "TUN {} / DNS {}",
                enabled(s.takeover.tun_active),
                enabled(s.takeover.dns_enabled)
            )))
        ]);

        let mut route = column![
            heading("POLICY GROUPS", "快捷策略组", 20),
            caption(format!(
                "CNRB 映像 {} B",
                self.runtime.rules().as_cnrb_bytes().len()
            )),
        ]
        .spacing(8);
        for group in s
            .group_order
            .iter()
            .filter_map(|name| s.groups.get(name))
            .take(3)
        {
            route = route.push(record(text(format!("{}  →  {}", group.name, group.now))));
        }
        if s.group_order.is_empty() {
            route = route.push(empty("加载包含策略组的配置后将在此显示当前选择。"));
        }
        route = route.push(action(
            "查看策略组 →",
            Tone::Panel,
            Some(Message::Page(Page::Routing)),
        ));

        let latest = s
            .nodes
            .values()
            .filter_map(|node| node.exit_observation.as_ref().map(|obs| (node, obs)))
            .max_by_key(|(_, obs)| obs.observed_unix_ms);
        let exit = panel(column![
            heading("OBSERVED EXIT", "最近观测出口", 20),
            if let Some((node, obs)) = latest {
                record(
                    column![
                        figure(obs.exit_ip.as_str()),
                        caption(format!(
                            "{} / ASN {}",
                            node.name,
                            obs.asn.as_deref().unwrap_or("未知")
                        ))
                    ]
                    .spacing(4),
                )
            } else {
                empty("测量节点出口后将在此显示观测结果。")
            }
        ]);
        column![
            core,
            row![
                container(flow).width(Length::FillPortion(3)),
                container(takeover).width(Length::FillPortion(2))
            ]
            .spacing(12),
            row![
                container(panel(route)).width(Length::FillPortion(3)),
                container(exit).width(Length::FillPortion(2))
            ]
            .spacing(12),
        ]
        .spacing(12)
    }

    fn listener_running(&self) -> bool {
        matches!(&*self.listener.state.borrow(), Ok(Some(_)))
    }

    fn routing(&self) -> Column<'_, Message> {
        let s = &self.sample;
        let mode = |label, key, choice| {
            action(
                label,
                Tone::PanelChoice(s.mode == key),
                Some(Message::Mode(choice)),
            )
        };
        let mut groups = column![
            heading("ROUTING MODE", "路由模式", 20),
            caption(format!("当前模式 / {}", s.mode)),
            row![
                mode("规则", "rule", RoutingMode::Rule),
                mode("全局", "global", RoutingMode::Global),
                mode("直连", "direct", RoutingMode::Direct)
            ]
            .spacing(8),
            heading("POLICY GROUPS", "策略组", 20),
        ]
        .spacing(10);
        if s.group_order.is_empty() {
            groups = groups.push(empty("加载包含策略组的配置后将在此显示组和成员。"));
        }
        for group in s.group_order.iter().filter_map(|name| s.groups.get(name)) {
            let summary = format!("{} / {} → {}", group.name, group.kind, group.now);
            if group.kind != "select" {
                groups = groups.push(record(text(summary)));
                continue;
            }
            let expanded = self.expanded_group.as_deref() == Some(group.name.as_str());
            groups = groups.push(record(
                row![
                    text(summary).width(Length::Fill),
                    action(
                        if expanded {
                            "收起成员"
                        } else {
                            "选择成员"
                        },
                        Tone::Panel,
                        Some(Message::ToggleGroup(group.name.clone()))
                    ),
                ]
                .spacing(12)
                .align_y(iced::Alignment::Center),
            ));
            if expanded {
                let mut members = column![caption("选择此策略组的成员")].spacing(4);
                for member in &group.all {
                    let selected = *member == group.now;
                    let label = if selected {
                        format!("{member} / 当前")
                    } else {
                        member.clone()
                    };
                    members = members.push(action(
                        label,
                        Tone::PanelChoice(selected),
                        Some(Message::Select(group.name.clone(), member.clone())),
                    ));
                }
                groups = groups.push(container(members).padding([0, 16]));
            }
        }

        let can_probe = !self.probing && !self.probe_url.is_empty();
        let probe_all = (can_probe && !s.nodes.is_empty()).then_some(Message::Probe(None));
        let mut measurements = column![
            heading("NODE MEASUREMENTS", "节点测量", 20),
            caption("测速地址（HTTP 或 HTTPS）"),
            ui::with_submit(
                input("测速地址", &self.probe_url).on_input(Message::ProbeUrl),
                probe_all.clone()
            ),
            caption("出口观测地址（可选）"),
            input("出口观测地址", &self.exit_url).on_input(Message::ExitUrl),
            action("全部测速", Tone::Panel, probe_all),
            caption("搜索节点名称或协议"),
            row![
                input("节点名称或协议", &self.search).on_input(Message::Search),
                action(
                    if self.sort {
                        "按名称排序"
                    } else {
                        "按延迟排序"
                    },
                    Tone::PanelChoice(self.sort),
                    Some(Message::Sort)
                ),
            ]
            .spacing(8)
            .align_y(iced::Alignment::Center),
        ]
        .spacing(8);
        if !self.routing_note.is_empty() {
            measurements = measurements.push(caption(&self.routing_note));
        }
        let query = self.search.to_lowercase();
        let mut nodes: Vec<_> = s
            .nodes
            .values()
            .filter(|node| {
                node.name.to_lowercase().contains(&query)
                    || node.protocol.to_lowercase().contains(&query)
            })
            .collect();
        if self.sort {
            nodes.sort_by_key(|node| node.probe_rtt_ms.unwrap_or(u64::MAX));
        }
        if nodes.is_empty() {
            measurements = measurements.push(empty(if s.nodes.is_empty() {
                "加载包含代理节点的配置后将在此显示节点。"
            } else {
                "没有匹配的节点，请尝试其他关键字。"
            }));
        }
        for node in nodes {
            let exit = node
                .exit_observation
                .as_ref()
                .map(|obs| {
                    format!(
                        "{} / {} / {} / {} ms UTC",
                        obs.exit_ip,
                        obs.country_code.as_deref().unwrap_or("—"),
                        obs.asn.as_deref().unwrap_or("—"),
                        obs.observed_unix_ms
                    )
                })
                .unwrap_or_else(|| "尚无观测".into());
            measurements = measurements.push(record(
                row![
                    column![
                        title(format!("{} / {}", node.name, node.protocol), 15),
                        caption(format!(
                            "握手 {} / 端到端 {} / EWMA {}",
                            ms(node.handshake_rtt_ms),
                            ms(node.probe_rtt_ms),
                            ms(node.ewma_rtt_ms)
                        )),
                        caption(format!("出口 {exit}")),
                    ]
                    .spacing(4)
                    .width(Length::Fill),
                    action(
                        "测量",
                        Tone::Panel,
                        can_probe.then(|| Message::Probe(Some(node.name.clone())))
                    ),
                ]
                .spacing(8)
                .align_y(iced::Alignment::Center),
            ));
        }
        column![panel(groups), panel(measurements)].spacing(12)
    }

    fn connections(&self) -> Column<'_, Message> {
        let mut sessions = column![
            heading("ACTIVE SESSIONS", "实时连接", 20),
            caption("已有连接沿用建立时出口")
        ]
        .spacing(8);
        if self.sample.connections.is_empty() {
            sessions = sessions.push(empty("有活动连接时将在此显示连接记录。"));
        }
        for c in &self.sample.connections {
            sessions = sessions.push(record(
                row![
                    column![
                        title(
                            format!("{}:{} / {}", c.host, c.destination_port, c.network),
                            15
                        ),
                        caption(format!(
                            "#{} / ↑ {} B/s / ↓ {} B/s",
                            c.id, c.upload_bps, c.download_bps
                        )),
                        caption(format!("{}  →  {}", c.rule, c.chains.join(" → "))),
                    ]
                    .spacing(4)
                    .width(Length::Fill),
                    action("查看路由", Tone::Panel, Some(Message::Trace(Some(c.id)))),
                ]
                .spacing(8)
                .align_y(iced::Alignment::Center),
            ));
        }
        column![row![
            container(panel(sessions)).width(Length::FillPortion(3)),
            container(panel(column![
                heading("ROUTE DETAILS", "路由详情", 20),
                if self.trace.is_empty() {
                    empty("选择活动连接以查看路由详情。")
                } else {
                    record(mono(&self.trace))
                }
            ]))
            .width(Length::FillPortion(2)),
        ]
        .spacing(12)]
    }

    fn profile(&self) -> Column<'_, Message> {
        let ready = !self.reading && !self.path.is_empty();
        let preview = ready.then_some(Message::Profile(false));
        column![
            panel(column![
                heading("LOCAL PROFILE", "本地配置", 20),
                caption("配置文件路径（YAML、JSON 或 CONF）"),
                ui::with_submit(
                    input("本地配置文件", &self.path).on_input(Message::Path),
                    preview.clone()
                ),
                caption("离线路由查询（可选域名或 IP）"),
                ui::with_submit(
                    input("域名或 IP", &self.target).on_input(Message::Target),
                    preview.clone()
                ),
                row![
                    action(
                        "预览配置差异",
                        if self.preview.is_some() {
                            Tone::Panel
                        } else {
                            Tone::Primary
                        },
                        preview
                    ),
                    action(
                        "应用此预览",
                        if self.preview.is_some() {
                            Tone::Primary
                        } else {
                            Tone::Panel
                        },
                        (ready && self.preview.is_some()).then_some(Message::Profile(true))
                    ),
                ]
                .spacing(8),
            ]),
            panel(column![
                heading("PREVIEW", "配置差异", 20),
                if self.profile_report.is_empty() {
                    empty(if self.reading {
                        "正在读取配置…"
                    } else {
                        "预览配置后将在此显示差异。"
                    })
                } else {
                    record(mono(&self.profile_report))
                },
            ])
        ]
        .spacing(12)
    }

    fn advanced(&self) -> Column<'_, Message> {
        let t = &self.sample.takeover;
        let mapping = self
            .runtime
            .dns()
            .and_then(|dns| match self.target.parse() {
                Ok(ip) => dns.peek_fake_ip_domain(ip),
                Err(_) => dns
                    .peek_domain_fake_ip(&self.target)
                    .map(|ip| ip.to_string()),
            });
        let trace = (!self.target.is_empty()).then_some(Message::Trace(None));
        let check = (!self.checking && !self.path.is_empty()).then_some(Message::Doctor);
        column![
            panel(column![
                heading("ROUTE SIMULATION", "路由模拟", 20),
                caption("域名或 IP"),
                ui::with_submit(
                    input("域名或 IP", &self.target).on_input(Message::Target),
                    trace.clone()
                ),
                action("查询实时策略", Tone::Primary, trace),
                if self.trace.is_empty() {
                    empty("查询后将在此显示匹配的路由。")
                } else {
                    record(mono(&self.trace))
                },
            ]),
            panel(column![
                heading("DNS / FAKE-IP", "DNS 与 Fake-IP", 20),
                record(caption(format!(
                    "DNS {} / 嗅探 {}",
                    enabled(t.dns_enabled),
                    enabled(t.sniff_enabled)
                ))),
                record(caption(format!(
                    "映射查询 / {}",
                    mapping.as_deref().unwrap_or("无匹配")
                ))),
                record(caption(
                    t.fake_ip_pool
                        .as_ref()
                        .map(|p| format!(
                            "IPv4 {}/{} / IPv6 {}/{}",
                            p.ipv4_used, p.ipv4_capacity, p.ipv6_used, p.ipv6_capacity
                        ))
                        .unwrap_or_else(|| "无活动 Fake-IP 池".into())
                )),
            ]),
            panel(column![
                heading("PROFILE CHECK", "配置体检", 20),
                caption("本地配置文件路径"),
                ui::with_submit(
                    input("本地配置文件", &self.path).on_input(Message::Path),
                    check.clone()
                ),
                action("运行体检", Tone::Panel, check),
                if self.doctor.is_empty() {
                    empty(if self.checking {
                        "正在检查配置…"
                    } else {
                        "运行体检后将在此显示报告。"
                    })
                } else {
                    record(mono(&self.doctor))
                },
            ]),
        ]
        .spacing(12)
    }

    fn service(&self) -> Column<'_, Message> {
        let control = |label, service_action| {
            action(
                label,
                Tone::Panel,
                (!self.service_busy).then_some(Message::Service(service_action)),
            )
        };
        let theme = |label, choice| {
            action(
                label,
                Tone::PanelChoice(self.appearance == choice),
                Some(Message::Theme(choice)),
            )
        };
        let state = if self.service_busy {
            "正在查询…"
        } else {
            self.service_state.as_str()
        };
        column![
            panel(column![
                heading("APPEARANCE", "外观", 20),
                row![
                    theme("跟随系统", Appearance::System),
                    theme("浅色", Appearance::Light),
                    theme("深色", Appearance::Dark)
                ]
                .spacing(8),
                caption(self.appearance_note),
            ]),
            panel(column![
                heading("NETWORK LISTENER", "网络监听", 20),
                figure(self.listener_label()),
                caption(format!(
                    "作用域 {} / TUN {}",
                    self.sample.takeover.network_scope,
                    enabled(self.sample.takeover.tun_active)
                )),
            ]),
            panel(column![
                heading("USER SERVICE", "用户服务", 20),
                mono("systemd --user / clashnext.service"),
                caption(state),
                row![
                    control("刷新状态", service::Action::Status),
                    control("启动服务", service::Action::Start),
                    control("停止服务", service::Action::Stop)
                ]
                .spacing(8),
                caption("用户服务有自己的监听地址与配置。此窗口只显示窗口本地核心的运行数据。"),
            ]),
        ]
        .spacing(12)
    }
}

fn subscriptions() -> iced::Subscription<Message> {
    use iced::keyboard::{key::Named, Key};
    iced::Subscription::batch([
        iced::time::every(Duration::from_secs(1)).map(|_| Message::Tick),
        iced::keyboard::on_key_press(|key, modifiers| match key {
            Key::Named(Named::Tab) => Some(Message::Focus(modifiers.shift())),
            Key::Character(key) if modifiers.alt() => key
                .parse::<usize>()
                .ok()
                .and_then(|n| n.checked_sub(1))
                .and_then(|i| PAGES.get(i))
                .map(|(page, _, _)| Message::Page(*page)),
            _ => None,
        }),
    ])
}

fn enabled(flag: bool) -> &'static str {
    if flag {
        "已启用"
    } else {
        "未启用"
    }
}

fn spark(values: impl Iterator<Item = u64>) -> String {
    let mut values: Vec<_> = values.collect();
    if values.len() > 36 {
        values.drain(..values.len() - 36);
    }
    let peak = values.iter().copied().max().unwrap_or(0).max(1);
    values
        .iter()
        .map(|v| {
            ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'][((*v as u128 * 7) / peak as u128) as usize]
        })
        .collect()
}

fn mono<'a>(value: impl Into<std::borrow::Cow<'a, str>>) -> iced::widget::Text<'a> {
    let value = value.into();
    let font = if value.is_ascii() {
        Font::MONOSPACE
    } else {
        CJK
    };
    text(value).font(font)
}

fn ms(sample: Option<u64>) -> String {
    sample
        .map(|ms| format!("{ms} ms"))
        .unwrap_or_else(|| "未测量".into())
}
