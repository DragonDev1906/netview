use std::fmt::Debug;

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub color: Color,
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

impl_color!(
    iface: "1;92",
    protocol: "1;34",
    hex: "90",
    common_options: "90",
    process: "92",
    pid: "90",
    syntax: "90",
    addr_broadcast: "96",
    addr_mine: "93",
    addr_local: "95",
    addr_inet: "0",
    less_important: "90",
    flags: "31" // TODO: Probably shouldn't use red
);
