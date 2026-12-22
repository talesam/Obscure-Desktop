//! Puts what the core reports into words in the user's language.

use gettextrs::gettext;
use obscure_core::Error;
use obscure_core::links::Security;

pub fn override_port_message(port: u16) -> String {
    gettext(
        "The configuration needs an inbound on 127.0.0.1 port %s, the local port in Preferences.",
    )
    .replace("%s", &port.to_string())
}

pub fn error_message(err: &Error) -> String {
    match err {
        Error::UnsupportedScheme(s) => {
            gettext("This kind of link is not supported yet: %s").replace("%s", s)
        }
        Error::MalformedLink(_) => gettext("The link looks incomplete or invalid."),
        Error::Http(e) if e.is_timeout() => gettext("The internet connection took too long."),
        Error::Http(e) if e.is_connect() => {
            gettext("Could not reach the internet to download the connection engine.")
        }
        Error::Http(_)
        | Error::NoAssetForArch(_)
        | Error::MalformedDigest(_)
        | Error::TooLarge { .. } => {
            gettext("Could not download the connection engine. Try again later.")
        }
        Error::GeoMissing { file, .. } => gettext(
            "The engine is missing the file %s, and it could not be downloaded. Check your internet connection.",
        )
        .replace("%s", file),
        Error::Checksum { .. } => gettext(
            "The downloaded file is corrupted. It will be downloaded again on the next attempt.",
        ),
        Error::Zip(_) => gettext("Could not extract the connection engine."),
        Error::CoreNotInstalled => gettext("The connection engine has not been downloaded yet."),
        Error::ConfigRejected(out) => {
            let hint = if out.contains("reality") || out.contains("publicKey") {
                gettext("Check the server's public key.")
            } else if out.contains("uuid") || out.contains("UUID") {
                gettext("The server identifier is not valid.")
            } else {
                gettext("Check the server details.")
            };
            format!(
                "{} {}",
                gettext("This server has a configuration the engine did not accept."),
                hint
            )
        }
        Error::PortInUse(_) => port_in_use(),
        Error::CoreExited { output, .. } if output.contains("address already in use") => {
            port_in_use()
        }
        Error::CoreExited { .. } => gettext("The connection engine stopped unexpectedly."),
        Error::NoAnswer => gettext(
            "The server did not answer. Check your internet connection or choose another server.",
        ),
        Error::StartTimeout(m) if m.starts_with("tunnel") => gettext(
            "The tunnel came up but no traffic passes through it. Check the connection log.",
        ),
        Error::StartTimeout(_) => gettext("The connection engine did not respond in time."),
        Error::SysProxy(_) => {
            gettext("Could not change the system proxy. The local connection is still available.")
        }
        Error::DBus(_) => gettext("Could not notify the system about the new proxy."),
        Error::Io { .. } | Error::Json(_) => gettext("Could not read or write Obscure's files."),
        Error::Stats(_) => gettext("Could not read traffic statistics."),
        Error::Latency(_) => gettext("The server did not respond to the latency test."),
        Error::Subscription(_) => gettext("The subscription could not be read. Check the address."),
        Error::ClashYaml => {
            gettext("This subscription is in Clash format, which Obscure does not support yet.")
        }
        Error::Tun(detail) if detail.contains("nosuid") => gettext(
            "Tunnel mode is not possible here: the engine is stored on a filesystem that ignores permissions (nosuid).",
        ),
        Error::Tun(_) => gettext("Could not get permission for tunnel mode."),
        Error::TunDismissed => gettext("Tunnel mode needs your permission to route all traffic."),
        Error::OverridePort(port) => override_port_message(*port),
        Error::InvalidOverride(_) => gettext("The custom configuration is not valid JSON."),
    }
}

pub fn security_label(security: &Security) -> String {
    match security.label() {
        Some(name) => name.to_owned(),
        None => gettext("No TLS"),
    }
}

fn port_in_use() -> String {
    gettext("The local port is already in use by another program. Change it in Preferences.")
}
