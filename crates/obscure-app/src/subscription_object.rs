//! GObject wrapper around a subscription, for list models.

use std::cell::{Cell, RefCell};

use gettextrs::{gettext, ngettext};
use gtk::glib;
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use obscure_core::profile::Subscription;
use obscure_core::stats::format_bytes;
use obscure_core::subscription::UserInfo;

mod imp {
    use super::*;

    #[derive(Debug, Default, glib::Properties)]
    #[properties(wrapper_type = super::SubscriptionObject)]
    pub struct SubscriptionObject {
        #[property(get, set)]
        pub id: RefCell<String>,
        #[property(get, set)]
        pub name: RefCell<String>,
        #[property(get, set)]
        pub subtitle: RefCell<String>,
        /// 0.0–1.0 of the quota used; `has_quota` gates the bar.
        #[property(get, set)]
        pub fraction: Cell<f64>,
        #[property(get, set)]
        pub has_quota: Cell<bool>,
        /// "", "warning" or "error": how close the quota is to its end.
        #[property(get, set)]
        pub quota_level: RefCell<String>,
        #[property(get, set)]
        pub expired: Cell<bool>,
        #[property(get, set)]
        pub updating: Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for SubscriptionObject {
        const NAME: &'static str = "ObscureSubscriptionObject";
        type Type = super::SubscriptionObject;
    }

    #[glib::derived_properties]
    impl ObjectImpl for SubscriptionObject {}
}

glib::wrapper! {
    pub struct SubscriptionObject(ObjectSubclass<imp::SubscriptionObject>);
}

impl SubscriptionObject {
    pub fn new(id: &str) -> Self {
        glib::Object::builder().property("id", id).build()
    }

    /// Shows the stored `sub`; a running update stays shown.
    pub fn update(&self, sub: &Subscription, server_count: usize) {
        let mut parts = vec![
            ngettext("%n server", "%n servers", server_count as u32)
                .replace("%n", &server_count.to_string()),
        ];
        let info = sub.user_info.unwrap_or_default();
        let fraction = info.fraction_used();
        let quota = fraction.and_then(quota_warning);
        let expired = info.expire.is_some_and(|at| has_expired(at, now()));
        parts.extend(usage(&info));
        if let Some((_, words)) = &quota {
            parts.push(words.clone());
        }
        parts.extend(info.expire.and_then(|at| expiry(at, expired)));
        self.set_name(sub.name.as_str());
        self.set_subtitle(parts.join(" · "));
        self.set_fraction(fraction.unwrap_or(0.0));
        self.set_has_quota(fraction.is_some());
        self.set_quota_level(quota.map_or("", |(level, _)| level));
        self.set_expired(expired);
    }
}

/// Panels say "unlimited" with a total of 0 or with none.
fn usage(info: &UserInfo) -> Option<String> {
    let used = format_bytes(info.used()?);
    Some(match info.total.filter(|total| *total > 0) {
        Some(total) => gettext("%a of %b used")
            .replace("%a", &used)
            .replace("%b", &format_bytes(total)),
        None => gettext("%s used").replace("%s", &used),
    })
}

/// Style class and words for a quota that is ending.
fn quota_warning(fraction: f64) -> Option<(&'static str, String)> {
    if fraction >= 1.0 {
        Some(("error", gettext("used up")))
    } else if fraction >= 0.95 {
        Some(("error", gettext("almost used up")))
    } else if fraction >= 0.8 {
        Some(("warning", gettext("running low")))
    } else {
        None
    }
}

/// 0 stands for a subscription that never expires.
fn has_expired(at: u64, now: u64) -> bool {
    at > 0 && at <= now
}

fn expiry(at: u64, expired: bool) -> Option<String> {
    let at = i64::try_from(at).ok().filter(|at| *at > 0)?;
    let date = glib::DateTime::from_unix_local(at)
        .and_then(|date| date.format("%x"))
        .ok()?;
    let text = if expired {
        gettext("expired on %d")
    } else {
        gettext("expires %d")
    };
    Some(text.replace("%d", &date))
}

fn now() -> u64 {
    u64::try_from(glib::real_time() / 1_000_000).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(used: Option<u64>, total: Option<u64>) -> UserInfo {
        UserInfo {
            download: used,
            total,
            ..UserInfo::default()
        }
    }

    #[test]
    fn unlimited_plan_shows_only_use() {
        for (used, total, text) in [
            (Some(2_100_000_000), Some(0), Some("2.1 GB used")),
            (Some(2_100_000_000), None, Some("2.1 GB used")),
            (Some(1000), Some(2000), Some("1.0 kB of 2.0 kB used")),
            (None, Some(2000), None),
        ] {
            assert_eq!(usage(&info(used, total)).as_deref(), text);
        }
    }

    #[test]
    fn quota_warns_before_it_ends() {
        for (percent, level) in [
            (0, None),
            (79, None),
            (80, Some("warning")),
            (94, Some("warning")),
            (95, Some("error")),
            (100, Some("error")),
            (150, Some("error")),
        ] {
            let fraction = info(Some(percent), Some(100)).fraction_used().unwrap();
            let warned = quota_warning(fraction).map(|(level, _)| level);
            assert_eq!(warned, level, "{percent}%");
        }
    }

    #[test]
    fn past_date_reads_as_expired() {
        for (at, now, expired) in [
            (0, 10, false),
            (11, 10, false),
            (10, 10, true),
            (9, 10, true),
        ] {
            assert_eq!(has_expired(at, now), expired, "{at}");
        }
        assert!(expiry(86_400, true).unwrap().starts_with("expired on "));
        assert!(expiry(86_400, false).unwrap().starts_with("expires "));
        assert_eq!(expiry(0, false), None);
        assert_eq!(expiry(u64::MAX, false), None);
    }
}
