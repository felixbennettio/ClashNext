use std::borrow::Cow;
use std::sync::LazyLock;

use iced::advanced::renderer::{self, Renderer as _};
use iced::advanced::widget::{operation, tree, Tree};
use iced::advanced::{layout, Clipboard, Layout, Shell, Widget};
use iced::keyboard::{self, key::Named, Key};
use iced::widget::{column, container, text, text_input, Column, Space, Text, TextInput};
use iced::{
    color, event, mouse, touch, Border, Color, Element, Event, Font, Length, Point, Rectangle,
    Renderer, Size, Theme,
};

use super::Message;

const COMMAND: Color = color!(0x161616);
pub(super) const COMMAND_INK: Color = color!(0xEDEDED);
const COMMAND_CHIP: Color = color!(0x2E2E2E);
const SIGNAL: Color = color!(0xFFFA00);
const CUT: u16 = 6;

struct Palette {
    paper: Color,
    panel: Color,
    ink: Color,
    quiet: Color,
    rule: Color,
    chip: Color,
}

const LIGHT: Palette = Palette {
    paper: color!(0xF4F4F2),
    panel: color!(0xFFFFFF),
    ink: color!(0x161616),
    quiet: color!(0x5C5C5C),
    rule: color!(0xD9D9D6),
    chip: color!(0xE4E4E0),
};
const DARK: Palette = Palette {
    paper: color!(0x191919),
    panel: color!(0x222222),
    ink: color!(0xEDEDED),
    quiet: color!(0xA3A3A3),
    rule: color!(0x353535),
    chip: color!(0x2E2E2E),
};

pub(super) const CJK: Font = Font::with_name("Noto Sans CJK SC");
const TITLE: Font = Font {
    weight: iced::font::Weight::Bold,
    ..CJK
};
const LETTERS: Font = Font {
    stretch: iced::font::Stretch::Expanded,
    weight: iced::font::Weight::Semibold,
    ..Font::DEFAULT
};
const FIGURES: Font = Font {
    weight: iced::font::Weight::Bold,
    ..Font::MONOSPACE
};

static LIGHT_THEME: LazyLock<Theme> = LazyLock::new(|| make_theme("Endfield Light", &LIGHT));
static DARK_THEME: LazyLock<Theme> = LazyLock::new(|| make_theme("Endfield Dark", &DARK));

fn make_theme(name: &str, p: &Palette) -> Theme {
    Theme::custom(
        name.to_owned(),
        iced::theme::Palette {
            background: p.paper,
            text: p.ink,
            primary: p.ink,
            success: p.ink,
            danger: p.ink,
        },
    )
}

pub(super) fn theme(dark: bool) -> Theme {
    if dark {
        (*DARK_THEME).clone()
    } else {
        (*LIGHT_THEME).clone()
    }
}

fn palette(theme: &Theme) -> &'static Palette {
    if theme.palette().background == DARK.paper {
        &DARK
    } else {
        &LIGHT
    }
}

pub(super) fn surface(theme: &Theme) -> container::Style {
    let p = palette(theme);
    container::Style {
        background: Some(p.paper.into()),
        text_color: Some(p.ink),
        ..Default::default()
    }
}

pub(super) fn command(_: &Theme) -> container::Style {
    container::Style {
        background: Some(COMMAND.into()),
        text_color: Some(COMMAND_INK),
        ..Default::default()
    }
}

pub(super) fn title<'a>(value: impl Into<Cow<'a, str>>, size: u16) -> Text<'a> {
    text(value.into()).font(TITLE).size(size)
}

pub(super) fn caption<'a>(value: impl Into<Cow<'a, str>>) -> Text<'a> {
    text(value.into()).size(13).style(|theme| text::Style {
        color: Some(palette(theme).quiet),
    })
}

pub(super) fn figure<'a>(value: impl Into<Cow<'a, str>>) -> Text<'a> {
    text(value.into()).font(FIGURES).size(15)
}

fn eyebrow(value: &str) -> Text<'static> {
    text(format!("// {value}")).font(LETTERS).size(11)
}

pub(super) fn command_label(value: &str) -> Text<'static> {
    eyebrow(value).color(COMMAND_INK)
}

pub(super) fn heading<'a>(english: &str, chinese: &'a str, size: u16) -> Column<'a, Message> {
    column![
        eyebrow(english).style(|theme| text::Style {
            color: Some(palette(theme).quiet)
        }),
        title(chinese, size),
    ]
    .spacing(3)
}

fn rule<'a>() -> Element<'a, Message> {
    container(Space::new(Length::Fill, 1))
        .style(|theme| container::Style {
            background: Some(palette(theme).rule.into()),
            ..Default::default()
        })
        .into()
}

pub(super) fn panel<'a>(content: Column<'a, Message>) -> Element<'a, Message> {
    column![
        rule(),
        container(content.spacing(10))
            .padding([14, 16])
            .width(Length::Fill)
            .style(|theme| {
                container::Style {
                    background: Some(palette(theme).panel.into()),
                    ..Default::default()
                }
            })
    ]
    .width(Length::Fill)
    .into()
}

pub(super) fn record<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    column![
        rule(),
        container(content).width(Length::Fill).padding([8, 0])
    ]
    .into()
}

pub(super) fn empty<'a>(value: &'static str) -> Element<'a, Message> {
    container(caption(value))
        .padding([12, 10])
        .width(Length::Fill)
        .style(|theme| container::Style {
            background: Some(palette(theme).paper.into()),
            ..Default::default()
        })
        .into()
}

pub(super) fn input<'a>(placeholder: &str, value: &str) -> TextInput<'a, Message> {
    text_input(placeholder, value)
        .padding(10)
        .size(15)
        .style(|theme, status| {
            let p = palette(theme);
            let focused = matches!(status, text_input::Status::Focused { .. });
            text_input::Style {
                background: p.paper.into(),
                border: Border::default()
                    .width(if focused { 2.0 } else { 1.0 })
                    .color(if focused { p.ink } else { p.quiet }),
                icon: p.quiet,
                placeholder: p.quiet,
                value: p.ink,
                selection: p.chip,
            }
        })
}

pub(super) fn with_submit<'a>(
    field: TextInput<'a, Message>,
    submit: Option<Message>,
) -> TextInput<'a, Message> {
    match submit {
        Some(message) => field.on_submit(message),
        None => field,
    }
}

#[derive(Clone, Copy)]
pub(super) enum Tone {
    Primary,
    Panel,
    PanelChoice(bool),
    Destination(bool),
}

impl Tone {
    fn colors(self, theme: &Theme, enabled: bool) -> (Color, Color, Color) {
        let p = palette(theme);
        match self {
            Self::Destination(false) => (COMMAND_CHIP, COMMAND_INK, COMMAND_INK),
            Self::Destination(true) => (SIGNAL, COMMAND, COMMAND),
            Self::Primary | Self::PanelChoice(true) if enabled => (SIGNAL, COMMAND, COMMAND),
            _ => (p.chip, if enabled { p.ink } else { p.quiet }, p.ink),
        }
    }
}

pub(super) fn action<'a>(
    label: impl Into<Cow<'a, str>>,
    tone: Tone,
    on_press: Option<Message>,
) -> Element<'a, Message> {
    Element::new(Pressable {
        label: title(label, 14).into(),
        tone,
        on_press,
        width: Length::Shrink,
        height: 44,
    })
}

pub(super) fn destination(
    english: &str,
    chinese: &str,
    selected: bool,
    message: Message,
) -> Element<'static, Message> {
    let title_text = if selected {
        format!("{chinese}  /  当前")
    } else {
        chinese.to_owned()
    };
    Element::new(Pressable {
        label: column![eyebrow(english), title(title_text, 15)]
            .spacing(1)
            .into(),
        tone: Tone::Destination(selected),
        on_press: Some(message),
        width: Length::Fill,
        height: 52,
    })
}

struct Pressable<'a> {
    label: Element<'a, Message>,
    tone: Tone,
    on_press: Option<Message>,
    width: Length,
    height: u16,
}

#[derive(Default)]
struct PressState {
    focused: bool,
    key_down: bool,
    mouse_down: bool,
    finger: Option<touch::Finger>,
}

impl operation::Focusable for PressState {
    fn is_focused(&self) -> bool {
        self.focused
    }
    fn focus(&mut self) {
        self.focused = true;
    }
    fn unfocus(&mut self) {
        self.focused = false;
        self.key_down = false;
    }
}

impl Widget<Message, Theme, Renderer> for Pressable<'_> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<PressState>()
    }
    fn state(&self) -> tree::State {
        tree::State::new(PressState::default())
    }
    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.label)]
    }
    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.label));
        if self.on_press.is_none() {
            *tree.state.downcast_mut::<PressState>() = PressState::default();
        }
    }
    fn size(&self) -> Size<Length> {
        Size::new(self.width, Length::Fixed(f32::from(self.height)))
    }

    fn layout(
        &self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let height = Length::Fixed(f32::from(self.height));
        let limits = limits.width(self.width).height(height);
        let padding = Size::new(28.0, 8.0);
        let child = self.label.as_widget().layout(
            &mut tree.children[0],
            renderer,
            &limits.shrink(padding).loose(),
        );
        let size = limits.resolve(
            self.width,
            height,
            Size::new(
                child.size().width + padding.width,
                child.size().height + padding.height,
            ),
        );
        let top = (size.height - child.size().height) / 2.0;
        layout::Node::with_children(size, vec![child.move_to(Point::new(12.0, top))])
    }

    fn operate(
        &self,
        tree: &mut Tree,
        _: Layout<'_>,
        _: &Renderer,
        operation: &mut dyn operation::Operation,
    ) {
        if self.on_press.is_some() {
            operation.focusable(tree.state.downcast_mut::<PressState>(), None);
        }
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        _: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        let state = tree.state.downcast_ref::<PressState>();
        let enabled = self.on_press.is_some();
        let (mut fill, text_color, focus) = self.tone.colors(theme, enabled);
        if enabled {
            let down = state.mouse_down || state.key_down || state.finger.is_some();
            let shade = if down {
                0.18
            } else if cursor.is_over(bounds) {
                0.08
            } else {
                0.0
            };
            fill = mix(fill, text_color, shade);
        }
        if state.focused && enabled {
            paint_cut(renderer, bounds, focus);
            paint_cut(
                renderer,
                Rectangle {
                    x: bounds.x + 2.0,
                    y: bounds.y + 2.0,
                    width: bounds.width - 4.0,
                    height: bounds.height - 4.0,
                },
                fill,
            );
        } else {
            paint_cut(renderer, bounds, fill);
        }
        self.label.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            &renderer::Style { text_color },
            layout.children().next().unwrap(),
            cursor,
            viewport,
        );
    }

    fn mouse_interaction(
        &self,
        _: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        _: &Renderer,
    ) -> mouse::Interaction {
        if self.on_press.is_some() && cursor.is_over(layout.bounds()) && cursor.is_over(*viewport) {
            mouse::Interaction::Pointer
        } else {
            mouse::Interaction::default()
        }
    }

    fn on_event(
        &mut self,
        tree: &mut Tree,
        event: Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _: &Renderer,
        _: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) -> event::Status {
        let Some(message) = &self.on_press else {
            return event::Status::Ignored;
        };
        let state = tree.state.downcast_mut::<PressState>();
        let bounds = layout.bounds();
        let hovered = cursor.is_over(bounds) && cursor.is_over(*viewport);
        let activate = match event {
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) if hovered => {
                state.mouse_down = true;
                false
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) if state.mouse_down => {
                state.mouse_down = false;
                hovered
            }
            Event::Touch(touch::Event::FingerPressed { id, position })
                if bounds.contains(position) && viewport.contains(position) =>
            {
                state.finger = Some(id);
                false
            }
            Event::Touch(touch::Event::FingerLifted { id, position })
                if state.finger == Some(id) =>
            {
                state.finger = None;
                bounds.contains(position) && viewport.contains(position)
            }
            Event::Touch(touch::Event::FingerLost { id, .. }) if state.finger == Some(id) => {
                state.finger = None;
                false
            }
            Event::Keyboard(keyboard::Event::KeyPressed {
                key: Key::Named(Named::Enter | Named::Space),
                ..
            }) if state.focused => {
                state.key_down = true;
                false
            }
            Event::Keyboard(keyboard::Event::KeyReleased {
                key: Key::Named(Named::Enter | Named::Space),
                ..
            }) if state.key_down => {
                state.key_down = false;
                state.focused
            }
            _ => return event::Status::Ignored,
        };
        if activate {
            shell.publish(message.clone());
        }
        event::Status::Captured
    }
}

fn mix(a: Color, b: Color, amount: f32) -> Color {
    Color::from_rgb(
        a.r + (b.r - a.r) * amount,
        a.g + (b.g - a.g) * amount,
        a.b + (b.b - a.b) * amount,
    )
}

fn paint_cut(renderer: &mut Renderer, bounds: Rectangle, fill: Color) {
    let cut = CUT.min(bounds.width as u16).min(bounds.height as u16);
    let upper = bounds.height - f32::from(cut);
    let quad = |renderer: &mut Renderer, bounds| {
        renderer.fill_quad(
            renderer::Quad {
                bounds,
                border: Border::default(),
                shadow: iced::Shadow::default(),
            },
            fill,
        )
    };
    quad(
        renderer,
        Rectangle {
            height: upper,
            ..bounds
        },
    );
    // One logical pixel per step keeps the diagonal crisp in the software renderer.
    for step in 1..=cut {
        quad(
            renderer,
            Rectangle {
                x: bounds.x,
                y: bounds.y + upper + f32::from(step - 1),
                width: bounds.width - f32::from(step),
                height: 1.0,
            },
        );
    }
}
