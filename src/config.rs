use std::fmt::Debug;

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub color: Color,
    pub vis: Visibility,
}

#[derive(Debug, Clone, Copy)]
pub struct Visibility {
    pub ethernet: DetailLevel,
    pub ip: DetailLevel,
    pub transport_layer: DetailLevel,
    pub tls: DetailLevel,
}

impl Default for Visibility {
    fn default() -> Self {
        Self {
            ethernet: DetailLevel::Hidden,
            ip: DetailLevel::Details,
            transport_layer: DetailLevel::Details,
            tls: DetailLevel::Complete,
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum DetailLevel {
    /// Only show protocol name
    Hidden,
    /// Only show really important information (e.g. addresses)
    Minimal,
    /// Additionally show options (those that aren't used on basically all packages)
    Details,
    /// Show as much detail as possible
    Complete,
}

macro_rules! impl_color {
    ($($name:ident: $default:expr),* $(,)?) => {
        #[derive(Debug, Clone)]
        pub struct Color {
            pub enabled: bool,
            $(
                pub $name: String,
            )*
        }

        impl Color {
            $(
                // TODO: Maybe there is a more efficient way to do this. I don't
                // think rustc can optimize away this memory allocation.
                pub fn $name(&self) -> String {
                    if self.enabled {
                        format!("\x1b[{}m", self.$name)
                    } else {
                        String::default()
                    }
                }
            )*
        }

        impl Default for Color {
            fn default() -> Self {
                Self {
                    enabled: true,
                    $(
                        $name: $default.to_owned(),
                    )*
                }
            }
        }
    };
}

impl Color {
    /// Allows using the reset (almost) like other colors, the only difference
    /// being that this returns a &str instead of a String.
    pub fn reset(&self) -> &'static str {
        "\x1b[0m"
    }
}

// Bold isn't always reset properly, so we just reset on every color change.
impl_color!(
    iface: "1;92",
    protocol: "1;34",
    sub_protocol: "0;34", // TODO: Maybe should be easier distinguishable, given how important the protocol is.
    hex: "0;90",
    common_options: "0;90",
    process: "0;92",
    pid: "0;90",
    syntax: "0;90",
    addr_broadcast: "0;96",
    addr_mine: "0;93",
    addr_local: "0;95",
    addr_inet: "0;0",
    less_important: "0;90",
    flags: "0;31", // TODO: Probably shouldn't use red
    rare_option: "0;31"
);
