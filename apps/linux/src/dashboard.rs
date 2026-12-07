use crate::{profile, service};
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
    Service,
}

#[derive(Debug, Clone)]
enum Message {
    Page(Page),
    Tick,
    Theme,
    Mode(RoutingMode),
    Select(String, String),
    Target(String),
    Trace(Option<u64>),
    Path(String),
    Profile(bool),
    ProfileDone(String),
    ProbeUrl(String),
    ExitUrl(String),
    Probe(String),
    ProbeDone(String),
    Service(service::Action),
    ServiceDone(String),
}

struct Dashboard {
    runtime: Arc<ProxyRuntime>,
    sample: RuntimeSnapshotV2,
    dark: bool,
    page: Page,
    path: String,
    target: String,
    trace: String,
    profile_report: String,
    reading: bool,
    probe_url: String,
    exit_url: String,
    probing: bool,
    routing_note: String,
    service_state: String,
    service_busy: bool,
}

pub fn run(runtime: Arc<ProxyRuntime>, path: Option<PathBuf>, dark: bool) -> iced::Result {
    iced::application(
        "ClashNext · Signal instrument",
        Dashboard::update,
        Dashboard::view,
    )
    .window_size(iced::Size::new(1000.0, 720.0))
    .theme(|state: &Dashboard| {
        if state.dark {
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
            dark,
            page: Page::Status,
            path: path
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            target: String::new(),
            trace: String::new(),
            profile_report: String::new(),
            reading: false,
            probe_url: String::new(),
            exit_url: String::new(),
            probing: false,
            routing_note: String::new(),
            service_state: "Unchecked".into(),
            service_busy: false,
        };
        (state, Task::none())
    })
}

impl Dashboard {
    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Tick => self.sample = self.runtime.snapshot_v2_typed(false),
            Message::Page(page) => {
                self.page = page;
                if page == Page::Service && !self.service_busy {
                    return self.update(Message::Service(service::Action::Status));
                }
            }
            Message::Theme => self.dark = !self.dark,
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
                let report =
                    self.runtime
                        .trace_live(&self.target, None, None, Some("tcp"), None, id);
                self.trace = serde_json::to_string_pretty(&report).unwrap_or_default();
            }
            Message::Path(path) => self.path = path,
            Message::Profile(apply) if !self.reading => {
                self.reading = true;
                let path = PathBuf::from(&self.path);
                let target = self.target.clone();
                let runtime = self.runtime.clone();
                return Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            if !apply {
                                return profile::inspect(&path, &target);
                            }
                            let profile =
                                profile::parse(profile::format(&path), &profile::read(&path)?)?;
                            runtime
                                .reload_profile(&profile)
                                .map_err(|_| "Profile rejected by runtime")?;
                            Ok("Applied to this window's proxy".into())
                        })
                        .await
                        .unwrap_or(Err("Profile worker stopped"))
                        .unwrap_or_else(str::to_owned)
                    },
                    Message::ProfileDone,
                );
            }
            Message::ProfileDone(report) => {
                self.reading = false;
                self.profile_report = report;
                self.trace.clear();
                self.sample = self.runtime.snapshot_v2_typed(false);
            }
            Message::ProbeUrl(url) => self.probe_url = url,
            Message::ExitUrl(url) => self.exit_url = url,
            Message::Probe(node) if !self.probing => {
                self.probing = true;
                self.routing_note = format!("Measuring {node}…");
                let (runtime, url, exit) = (
                    self.runtime.clone(),
                    self.probe_url.clone(),
                    self.exit_url.clone(),
                );
                return Task::perform(
                    async move {
                        match runtime
                            .probe_target_detailed(
                                &node,
                                &url,
                                (!exit.is_empty()).then_some(exit.as_str()),
                                Duration::from_secs(10),
                            )
                            .await
                        {
                            Ok(_) => format!("Measurement complete · {node}"),
                            Err(err) => format!("Measurement failed · {err}"),
                        }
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
        let dark = self.dark;
        let canvas = if dark {
            color!(0x0D1015)
        } else {
            color!(0xF7F8FA)
        };
        let plane = if dark {
            color!(0x151A22)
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
        let mut nav = row![].spacing(6);
        for (page, title) in [
            (Page::Status, "Status"),
            (Page::Routing, "Routing"),
            (Page::Connections, "Connections"),
            (Page::Profile, "Profile"),
            (Page::Service, "User service"),
        ] {
            let mut tab = button(title).on_press(Message::Page(page));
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
            Page::Service => self.service(),
        };
        let panel = container(scrollable(page.padding(20)))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_| container::Style {
                background: Some(plane.into()),
                ..Default::default()
            });
        let body = column![
            row![
                text("ClashNext").size(32),
                text(self.sample.engine.as_str()).color(accent).size(17),
                iced::widget::horizontal_space(),
                button(if dark { "Light" } else { "Dark" }).on_press(Message::Theme)
            ]
            .align_y(iced::Alignment::Center),
            nav,
            panel
        ]
        .spacing(16)
        .padding(22);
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
        let chain = s
            .connections
            .first()
            .map(|c| c.chains.join(" → "))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "No active chain".into());
        let counts = &s.counts;
        let traffic = &s.traffic;
        column![
            text("Session status").size(28),
            text(format!("This window  /  {}", s.origin)),
            text("Signal flow").size(20),
            mono(format!(
                "{} inbound   →   {} rules ({})   →   {chain}",
                counts.active_connections, s.rule_count, s.mode
            )),
            text("Loopback mixed listener").size(20),
            mono(s.takeover.listen_addr.as_deref().unwrap_or("Offline")),
            text("Traffic").size(20),
            mono(format!(
                "↑ {} B/s     ↓ {} B/s",
                traffic.up_bps, traffic.down_bps
            )),
            mono(format!(
                "Uploaded {} B     Downloaded {} B",
                traffic.bytes_uploaded, traffic.bytes_downloaded
            )),
            mono(
                traffic
                    .history
                    .iter()
                    .map(|sample| sample.up_bps.saturating_add(sample.down_bps))
                    .max()
                    .map_or_else(
                        || "Peak: awaiting first sample".to_owned(),
                        |peak| format!(
                            "Peak ({} samples): {peak} B/s combined",
                            traffic.history.len()
                        )
                    )
            ),
            text("Sessions").size(20),
            mono(format!(
                "{} total    {} direct    {} proxied    {} rejected",
                counts.total_connections,
                counts.direct_connections,
                counts.proxied_connections,
                counts.rejected_connections
            )),
            mono(format!(
                "TUN {}   DNS {}   Sniff {}",
                s.takeover.tun_active, s.takeover.dns_enabled, s.takeover.sniff_enabled
            ))
        ]
        .spacing(14)
    }

    fn routing(&self) -> Column<'_, Message> {
        let s = &self.sample;
        let mut body = column![
            text("Routing").size(28),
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
            .push(text("Node measurements").size(20))
            .push(text_input("HTTP(S) probe URL", &self.probe_url).on_input(Message::ProbeUrl))
            .push(
                text_input("Exit observation URL (optional)", &self.exit_url)
                    .on_input(Message::ExitUrl),
            )
            .push(text(&self.routing_note));
        if s.nodes.is_empty() {
            body = body.push(text("No proxy nodes in this profile"));
        }
        for node in s.nodes.values() {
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
            body = body
                .push(
                    row![
                        text(format!("{}  /  {}", node.name, node.protocol)),
                        button("Measure").on_press_maybe(
                            (!self.probing && !self.probe_url.is_empty())
                                .then(|| Message::Probe(node.name.clone()))
                        )
                    ]
                    .spacing(16),
                )
                .push(mono(format!(
                    "Handshake {}   HTTP(S) {}   EWMA {}",
                    ms(node.handshake_rtt_ms),
                    ms(node.probe_rtt_ms),
                    ms(node.ewma_rtt_ms)
                )))
                .push(mono(format!("Exit {exit}")));
        }
        body
    }

    fn connections(&self) -> Column<'_, Message> {
        let mut body = column![
            text("Connections").size(28),
            text_input("Trace target (hostname or IP)", &self.target).on_input(Message::Target),
            button("Trace current policy")
                .on_press_maybe((!self.target.is_empty()).then_some(Message::Trace(None))),
            mono(&self.trace)
        ]
        .spacing(12);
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
        body
    }

    fn profile(&self) -> Column<'_, Message> {
        let ready = !self.reading && !self.path.is_empty();
        column![
            text("Profile checks").size(28),
            text_input("Profile path (.yaml, .json, .conf)", &self.path).on_input(Message::Path),
            text_input("Offline rule query (optional hostname or IP)", &self.target)
                .on_input(Message::Target),
            row![
                button("Inspect offline").on_press_maybe(ready.then_some(Message::Profile(false))),
                button("Apply to window").on_press_maybe(ready.then_some(Message::Profile(true)))
            ]
            .spacing(8),
            mono(&self.profile_report)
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
            text("User service").size(28),
            text("systemd --user  /  clashnext.service"),
            mono(state),
            row![control("Refresh", service::Action::Status), control("Start", service::Action::Start), control("Stop", service::Action::Stop)].spacing(8),
            text("The service owns a separate listener and profile. Dashboard telemetry and routing controls belong to this window.")
        ].spacing(14)
    }
}

fn mono<'a>(value: impl Into<std::borrow::Cow<'a, str>>) -> iced::widget::Text<'a> {
    text(value.into()).font(Font::MONOSPACE)
}

fn ms(sample: Option<u64>) -> String {
    sample
        .map(|ms| format!("{ms} ms"))
        .unwrap_or_else(|| "Unmeasured".into())
}
