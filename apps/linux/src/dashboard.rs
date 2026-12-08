use crate::{desktop, listener::Listener, profile, service};
use cn_client::RuntimeSnapshotV2;
use cn_dataplane::runtime::ProxyRuntime;
use cn_ir::model::RoutingMode;
use iced::widget::{
    button, column, container, pick_list, row, scrollable, text, text_input, Column,
};
use iced::{color, Element, Font, Length, Task, Theme};
use std::{path::PathBuf, sync::Arc, time::Duration};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Page {
    Status,
    Routing,
    Connections,
    Profile,
    Advanced,
    Settings,
}

const PAGES: [(Page, &str); 6] = [
    (Page::Status, "首页"),
    (Page::Routing, "策略"),
    (Page::Connections, "连接"),
    (Page::Profile, "配置"),
    (Page::Advanced, "高级功能"),
    (Page::Settings, "设置"),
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
    Tick,
    Theme(Appearance),
    SystemDark(bool),
    Listener(bool),
    Search(String),
    Sort,
    Mode(RoutingMode),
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
    listener: Listener,
    tray: desktop::Tray,
    ticks: u8,
    source: Source,
    preview: Option<Source>,
    search: String,
    sort: bool,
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
        .default_font(Font::with_name("Noto Sans CJK SC"))
        .window_size(iced::Size::new(1160.0, 760.0))
        .theme(|state: &Dashboard| {
            if state.dark() {
                Theme::Dark
            } else {
                Theme::Light
            }
        })
        .subscription(|_| iced::time::every(Duration::from_secs(1)).map(|_| Message::Tick))
        .run_with(move || {
            let state = Dashboard {
                sample: runtime.snapshot_v2_typed(false),
                runtime,
                listener,
                source,
                preview: None,
                search: String::new(),
                sort: false,
                appearance: if dark {
                    Appearance::Dark
                } else {
                    Appearance::load()
                },
                system_dark: false,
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
                service_state: "Unchecked".into(),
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
                if let Err(err) = choice.save() {
                    eprintln!("Could not save appearance: {err}");
                }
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
            Message::Select(group, member) => {
                self.routing_note = match self.runtime.select_group(&group, &member) {
                    Ok(()) => format!("{group} → {member}"),
                    Err(_) => "Selection unavailable".into(),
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
        let dark = self.dark();
        let canvas = if dark {
            color!(0x0D1117)
        } else {
            color!(0xF4F6FA)
        };
        let plane = if dark {
            color!(0x161C26)
        } else {
            color!(0xFFFFFF)
        };
        let ink = if dark {
            color!(0xEDF1F7)
        } else {
            color!(0x11161F)
        };
        let accent = if dark {
            color!(0x3B82F6)
        } else {
            color!(0x2563EB)
        };
        let mut nav = column![
            text("ClashNext").size(28),
            text(self.sample.engine.as_str()).color(accent)
        ]
        .spacing(12)
        .padding(16)
        .width(168);
        for (page, title) in PAGES {
            let mut tab = button(title)
                .width(Length::Fill)
                .padding(10)
                .on_press(Message::Page(page));
            if self.page != page {
                tab = tab.style(button::secondary);
            }
            nav = nav.push(tab);
        }
        let page = match self.page {
            Page::Status => self.status(),
            Page::Routing => self.routing(),
            Page::Connections => self.connections(),
            Page::Profile => self.profile(),
            Page::Settings => self.service(),
            Page::Advanced => self.advanced(),
        };
        let panel = container(scrollable(page.padding(20)))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_| container::Style {
                background: Some(plane.into()),
                border: iced::border::rounded(14),
                ..Default::default()
            });
        let rail = container(nav)
            .height(Length::Fill)
            .style(move |_| container::Style {
                background: Some(
                    if dark {
                        color!(0x11161F)
                    } else {
                        color!(0xEDF1F7)
                    }
                    .into(),
                ),
                border: iced::border::rounded(14),
                ..Default::default()
            });
        let body = row![rail, panel].spacing(16).padding(18);
        container(body)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_| container::Style {
                background: Some(canvas.into()),
                text_color: Some(ink),
                ..Default::default()
            })
            .into()
    }

    fn status(&self) -> Column<'_, Message> {
        let s = &self.sample;
        let traffic = &s.traffic;
        let running = self.listener_running();
        let core = row![
            column![
                text(if running {
                    "本地核心运行中"
                } else {
                    "本地核心已停止"
                })
                .size(23),
                text(format!(
                    "{}   ·   {} 条规则   ·   {}",
                    s.mode,
                    s.rule_count,
                    self.listener_label()
                ))
            ]
            .spacing(5)
            .width(Length::Fill),
            button(if running {
                "停止核心"
            } else {
                "启动核心"
            })
            .on_press(Message::Listener(!running))
        ]
        .align_y(iced::Alignment::Center);
        let takeover = column![
            text("接管方式").size(20),
            text("系统代理").size(16),
            text("由桌面网络设置管理"),
            text(if s.takeover.tun_active {
                "TUN 已启用"
            } else {
                "TUN 未启用"
            }),
            text(if s.takeover.dns_enabled {
                "DNS 已启用"
            } else {
                "DNS 未启用"
            })
        ];
        let route = column![
            text("策略与规则").size(20),
            mono(format!("{} 条规则 · {}", s.rule_count, s.mode)),
            mono(format!(
                "CNRB 映像 {} B",
                self.runtime.rules().as_cnrb_bytes().len()
            )),
            text(format!("活动连接 {}", s.counts.active_connections)),
            button("查看策略组").on_press(Message::Page(Page::Routing))
        ];
        let flow = column![
            text("实时速率").size(20),
            mono(format!(
                "↑ {} B/s    ↓ {} B/s",
                traffic.up_bps, traffic.down_bps
            ))
            .size(22),
            mono(format!(
                "上传  {}",
                spark(traffic.history.iter().map(|p| p.up_bps))
            )),
            mono(format!(
                "下载  {}",
                spark(traffic.history.iter().map(|p| p.down_bps))
            )),
            mono(format!(
                "累计 ↑ {} B    ↓ {} B",
                traffic.bytes_uploaded, traffic.bytes_downloaded
            ))
        ];
        let latest = s
            .nodes
            .values()
            .filter_map(|n| n.exit_observation.as_ref().map(|obs| (n, obs)))
            .max_by_key(|(_, obs)| obs.observed_unix_ms);
        let exit = column![
            text("最近观测出口").size(20),
            mono(
                latest
                    .map(|(_, obs)| obs.exit_ip.as_str())
                    .unwrap_or("尚无观测")
            ),
            text(
                latest
                    .map(|(node, obs)| format!(
                        "{} · ASN {}",
                        node.name,
                        obs.asn.as_deref().unwrap_or("未知")
                    ))
                    .unwrap_or_default()
            )
        ];
        column![
            text("首页").size(32),
            tile(column![core]),
            row![tile(flow), tile(takeover)].spacing(12),
            row![tile(route), tile(exit)].spacing(12)
        ]
        .spacing(14)
    }

    fn listener_running(&self) -> bool {
        matches!(&*self.listener.state.borrow(), Ok(Some(_)))
    }
    fn routing(&self) -> Column<'_, Message> {
        let s = &self.sample;
        let mut body = column![
            text("策略").size(32),
            text(format!("Current mode  /  {}", s.mode)),
            row![
                button("Rule").on_press(Message::Mode(RoutingMode::Rule)),
                button("Global").on_press(Message::Mode(RoutingMode::Global)),
                button("Direct").on_press(Message::Mode(RoutingMode::Direct))
            ]
            .spacing(6),
            text("Policy groups").size(20)
        ]
        .spacing(12);
        for g in s.group_order.iter().filter_map(|name| s.groups.get(name)) {
            if g.kind != "select" {
                body = body.push(text(format!("{}  /  {}  →  {}", g.name, g.kind, g.now)));
                continue;
            }
            let name = g.name.clone();
            body = body.push(
                row![
                    text(format!("{}  /  {}", g.name, g.kind)),
                    pick_list(g.all.as_slice(), Some(g.now.clone()), move |member| {
                        Message::Select(name.clone(), member)
                    })
                ]
                .spacing(16),
            );
        }
        body = body
            .push(
                row![
                    text("节点测量").size(20),
                    button("全部测速").on_press_maybe(
                        (!self.probing && !self.probe_url.is_empty() && !s.nodes.is_empty())
                            .then_some(Message::Probe(None))
                    )
                ]
                .spacing(12),
            )
            .push(
                row![
                    text_input("搜索节点或协议", &self.search).on_input(Message::Search),
                    button(if self.sort {
                        "按名称排序"
                    } else {
                        "按延迟排序"
                    })
                    .on_press(Message::Sort)
                ]
                .spacing(8),
            )
            .push(text_input("HTTP(S) probe URL", &self.probe_url).on_input(Message::ProbeUrl))
            .push(
                text_input("Exit observation URL (optional)", &self.exit_url)
                    .on_input(Message::ExitUrl),
            )
            .push(text(&self.routing_note));
        if s.nodes.is_empty() {
            body = body.push(text("No proxy nodes in this profile"));
        }
        let q = self.search.to_lowercase();
        let mut nodes: Vec<_> = s
            .nodes
            .values()
            .filter(|n| {
                n.name.to_lowercase().contains(&q) || n.protocol.to_lowercase().contains(&q)
            })
            .collect();
        if self.sort {
            nodes.sort_by_key(|n| n.probe_rtt_ms.unwrap_or(u64::MAX));
        }
        for chunk in nodes.chunks(3) {
            let mut cards = row![].spacing(8);
            for &node in chunk {
                let exit = node
                    .exit_observation
                    .as_ref()
                    .map(|e| {
                        format!(
                            "{}  {}  {}  @ {} ms UTC",
                            e.exit_ip,
                            e.country_code.as_deref().unwrap_or("—"),
                            e.asn.as_deref().unwrap_or("—"),
                            e.observed_unix_ms
                        )
                    })
                    .unwrap_or_else(|| "Unobserved".into());
                let latency_color = match node.probe_rtt_ms {
                    Some(0..=79) => color!(0x10B981),
                    Some(80..=180) => color!(0xF59E0B),
                    Some(_) => color!(0xEF4444),
                    None if !node.healthy => color!(0xEF4444),
                    None => color!(0x8390A4),
                };
                let card = column![
                    column![
                        text(format!("{}  /  {}", node.name, node.protocol)),
                        button("Measure").on_press_maybe(
                            (!self.probing && !self.probe_url.is_empty())
                                .then(|| Message::Probe(Some(node.name.clone())))
                        )
                    ]
                    .spacing(8),
                    mono(format!(
                        "握手 {}\n端到端 {}\nEWMA {}",
                        ms(node.handshake_rtt_ms),
                        ms(node.probe_rtt_ms),
                        ms(node.ewma_rtt_ms)
                    ))
                    .color(latency_color),
                    mono(format!("出口 {exit}"))
                ]
                .spacing(8);
                cards = cards.push(
                    container(card)
                        .style(container::rounded_box)
                        .padding(12)
                        .width(Length::FillPortion(1)),
                );
            }
            body = body.push(cards);
        }
        body
    }

    fn connections(&self) -> Column<'_, Message> {
        let mut body = column![text("连接").size(32), text("已有连接沿用建立时出口")].spacing(12);
        if self.sample.connections.is_empty() {
            body = body.push(text("No active sessions"));
        }
        for c in &self.sample.connections {
            body = body
                .push(mono(format!(
                    "#{}  {}  {}:{}   ↑ {} B/s   ↓ {} B/s",
                    c.id, c.network, c.host, c.destination_port, c.upload_bps, c.download_bps
                )))
                .push(text(format!("{}  →  {}", c.rule, c.chains.join(" → "))))
                .push(button("Trace observed session").on_press(Message::Trace(Some(c.id))));
        }
        column![row![
            body.width(Length::FillPortion(3)),
            container(column![text("路由详情").size(20), mono(&self.trace)])
                .padding(12)
                .style(container::rounded_box)
                .width(Length::FillPortion(2))
        ]
        .spacing(12)]
    }

    fn profile(&self) -> Column<'_, Message> {
        let ready = !self.reading && !self.path.is_empty();
        column![
            text("配置").size(32),
            text_input("Profile path (.yaml, .json, .conf)", &self.path).on_input(Message::Path),
            text_input("Offline rule query (optional hostname or IP)", &self.target)
                .on_input(Message::Target),
            row![
                button("预览配置差异").on_press_maybe(ready.then_some(Message::Profile(false))),
                button("应用此预览").on_press_maybe(
                    (ready && self.preview.is_some()).then_some(Message::Profile(true))
                )
            ]
            .spacing(8),
            mono(&self.profile_report)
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
        column![
            text("高级功能").size(32),
            text("路由模拟").size(20),
            text_input("域名或 IP", &self.target).on_input(Message::Target),
            button("查询实时策略")
                .on_press_maybe((!self.target.is_empty()).then_some(Message::Trace(None))),
            mono(&self.trace),
            text("DNS 与 Fake-IP").size(20),
            mono(format!("DNS {} · 嗅探 {}", t.dns_enabled, t.sniff_enabled)),
            mono(format!(
                "映射查询  {}",
                mapping.as_deref().unwrap_or("无匹配")
            )),
            mono(
                t.fake_ip_pool
                    .as_ref()
                    .map(|p| format!(
                        "IPv4  {}/{}    IPv6  {}/{}",
                        p.ipv4_used, p.ipv4_capacity, p.ipv6_used, p.ipv6_capacity
                    ))
                    .unwrap_or_else(|| "无活动 Fake-IP 池".into())
            ),
            text("配置体检 · cn doctor").size(20),
            text_input("本地配置文件", &self.path).on_input(Message::Path),
            button("运行体检").on_press_maybe(
                (!self.checking && !self.path.is_empty()).then_some(Message::Doctor)
            ),
            mono(&self.doctor)
        ]
        .spacing(12)
    }
    fn service(&self) -> Column<'_, Message> {
        let control = |label, action| {
            button(label).on_press_maybe((!self.service_busy).then_some(Message::Service(action)))
        };
        let state = if self.service_busy {
            "Checking…"
        } else {
            self.service_state.as_str()
        };
        column![
            text("设置").size(32),text("外观").size(20),row![self.theme_button("浅色",Appearance::Light),self.theme_button("深色",Appearance::Dark),self.theme_button("跟随系统",Appearance::System)].spacing(8),text("网络监听").size(20),mono(self.listener_label()),text(format!("作用域 {} · TUN {}",self.sample.takeover.network_scope,self.sample.takeover.tun_active)),text("用户服务").size(20),
            text("systemd --user  /  clashnext.service"),
            mono(state),
            row![control("Refresh", service::Action::Status), control("Start", service::Action::Start), control("Stop", service::Action::Stop)].spacing(8),
            text("The service owns a separate listener and profile. Dashboard telemetry and routing controls belong to this window.")
        ].spacing(14)
    }
    fn theme_button(&self, label: &'static str, choice: Appearance) -> Element<'static, Message> {
        let b = button(label).on_press(Message::Theme(choice));
        if choice == self.appearance {
            b.into()
        } else {
            b.style(button::secondary).into()
        }
    }
}

fn tile<'a>(content: Column<'a, Message>) -> Element<'a, Message> {
    container(content.spacing(10))
        .padding(16)
        .style(|theme: &Theme| {
            let dark = matches!(theme, Theme::Dark);
            container::Style {
                background: Some(
                    if dark {
                        color!(0x161C26)
                    } else {
                        color!(0xFFFFFF)
                    }
                    .into(),
                ),
                border: iced::border::rounded(14).width(1).color(if dark {
                    color!(0x293344)
                } else {
                    color!(0xDFE5EF)
                }),
                ..Default::default()
            }
        })
        .width(Length::Fill)
        .into()
}

fn spark(values: impl Iterator<Item = u64>) -> String {
    let values: Vec<_> = values.collect();
    if values.is_empty() {
        return "等待采样".into();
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
        Font::with_name("Noto Sans CJK SC")
    };
    text(value).font(font)
}

fn ms(sample: Option<u64>) -> String {
    sample
        .map(|ms| format!("{ms} ms"))
        .unwrap_or_else(|| "Unmeasured".into())
}
