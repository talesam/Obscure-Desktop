//! "Live connections": a terminal-like stream of what is going where,
//! built from Xray's access log. Color tells the route: via the server,
//! direct, or blocked. The style sheet gives the colors to the legend, and
//! the text takes them from there.

use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::{gettext, ngettext};
use gtk::glib;
use gtk::glib::clone;
use obscure_core::access::{AccessEvent, Verdict};

use crate::connection::{AccessEventBox, ConnectionManager};

mod imp {
    use super::*;

    #[derive(Debug, Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/talesam/Obscure/ui/connections-dialog.ui")]
    pub struct ConnectionsDialog {
        #[template_child]
        pub copy_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub clear_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub pause_button: TemplateChild<gtk::ToggleButton>,
        #[template_child]
        pub counter_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub proxy_legend: TemplateChild<gtk::Label>,
        #[template_child]
        pub direct_legend: TemplateChild<gtk::Label>,
        #[template_child]
        pub block_legend: TemplateChild<gtk::Label>,
        #[template_child]
        pub scrolled: TemplateChild<gtk::ScrolledWindow>,
        #[template_child]
        pub text_view: TemplateChild<gtk::TextView>,
        pub manager: std::cell::OnceCell<ConnectionManager>,
        pub handlers: std::cell::RefCell<Vec<glib::SignalHandlerId>>,
        pub count: std::cell::Cell<usize>,
        /// Connections made since the view was paused.
        pub missed: std::cell::Cell<usize>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for ConnectionsDialog {
        const NAME: &'static str = "ObscureConnectionsDialog";
        type Type = super::ConnectionsDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    #[gtk::template_callbacks]
    impl ConnectionsDialog {
        #[template_callback]
        fn on_pause_toggled(&self, button: &gtk::ToggleButton) {
            let missed = self.missed.take();
            if let (false, Some(m)) = (button.is_active(), self.manager.get()) {
                let events = m.access_events();
                for ev in &events[events.len().saturating_sub(missed)..] {
                    self.obj().append(ev);
                }
            }
        }

        #[template_callback]
        fn on_copy_clicked(&self, _b: &gtk::Button) {
            let buffer = self.text_view.buffer();
            let text = buffer.text(&buffer.start_iter(), &buffer.end_iter(), false);
            self.obj().clipboard().set_text(&text);
        }

        #[template_callback]
        fn on_clear_clicked(&self, _b: &gtk::Button) {
            if let Some(m) = self.manager.get() {
                m.clear_access_events();
            }
            self.text_view.buffer().set_text("");
            self.missed.set(0);
            self.obj().set_count(0);
            self.copy_button.set_sensitive(false);
            self.clear_button.set_sensitive(false);
            // The button that had the focus cannot keep it.
            self.obj().child_focus(gtk::DirectionType::TabForward);
        }
    }

    impl ObjectImpl for ConnectionsDialog {
        fn constructed(&self) {
            self.parent_constructed();
            let tags = self.text_view.buffer().tag_table();
            for name in ["time", "proxy", "direct", "block", "rejected"] {
                tags.add(&gtk::TextTag::new(Some(name)));
            }
            if let Some(tag) = tags.lookup("block") {
                tag.set_strikethrough(true);
            }
            adw::StyleManager::default().connect_closure(
                "notify",
                false,
                glib::closure_local!(
                    #[watch(rename_to = dialog)]
                    self.obj(),
                    move |_: adw::StyleManager, _: glib::ParamSpec| {
                        // The legend has its new colors only after the next frame.
                        glib::idle_add_local_once(clone!(
                            #[weak]
                            dialog,
                            move || dialog.imp().color_text()
                        ));
                    }
                ),
            );
        }

        fn dispose(&self) {
            if let Some(m) = self.manager.get() {
                for id in self.handlers.take() {
                    glib::signal::signal_handler_disconnect(m, id);
                }
            }
        }
    }

    impl ConnectionsDialog {
        fn color_text(&self) {
            let tags = self.text_view.buffer().tag_table();
            for (name, legend) in [
                ("time", &self.direct_legend),
                ("proxy", &self.proxy_legend),
                ("direct", &self.direct_legend),
                ("block", &self.block_legend),
                ("rejected", &self.block_legend),
            ] {
                if let Some(tag) = tags.lookup(name) {
                    tag.set_foreground_rgba(Some(&legend.color()));
                }
            }
        }
    }

    impl WidgetImpl for ConnectionsDialog {
        /// The legend inherits its colors, so it has none before this.
        fn map(&self) {
            self.parent_map();
            self.color_text();
        }
    }
    impl AdwDialogImpl for ConnectionsDialog {}
}

glib::wrapper! {
    pub struct ConnectionsDialog(ObjectSubclass<imp::ConnectionsDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl ConnectionsDialog {
    pub fn new(manager: &ConnectionManager) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        imp.manager.set(manager.clone()).expect("set once");

        let events = manager.access_events();
        for ev in &events {
            dialog.append(ev);
        }
        dialog.set_count(events.len());

        manager
            .bind_property("connected", &*imp.banner, "revealed")
            .invert_boolean()
            .sync_create()
            .build();

        let id = manager.connect_closure(
            "access-event",
            false,
            glib::closure_local!(
                #[weak]
                dialog,
                move |_m: ConnectionManager, ev: AccessEventBox| {
                    let imp = dialog.imp();
                    if imp.pause_button.is_active() {
                        imp.missed.set(imp.missed.get() + 1);
                    } else {
                        dialog.append(&ev.0);
                    }
                    dialog.set_count(imp.count.get() + 1);
                }
            ),
        );
        imp.handlers.borrow_mut().push(id);
        dialog
    }

    fn append(&self, ev: &AccessEvent) {
        let imp = self.imp();

        let (arrow, tag, route) = match (ev.verdict, ev.outbound.as_str()) {
            (Verdict::Rejected, _) => ("✕", "rejected", gettext("rejected")),
            (_, "block") => ("✕", "block", gettext("blocked")),
            (_, "direct") => ("→", "direct", gettext("direct")),
            (_, "proxy") => ("→", "proxy", gettext("via server")),
            // DNS-over-HTTPS lookups are logged as `[local]`.
            (_, "") if ev.inbound == "local" => ("→", "direct", gettext("DNS lookup")),
            (_, other) => ("→", "direct", other.to_owned()),
        };
        let net = ev.network.as_deref().unwrap_or("").to_uppercase();
        let method = ev
            .method
            .as_deref()
            .map(|m| format!("{m} "))
            .unwrap_or_default();
        let line = if net.is_empty() {
            format!("{method}{}  {arrow} {route}", ev.destination)
        } else {
            format!("{net:<3} {method}{}  {arrow} {route}", ev.destination)
        };
        crate::textlog::append_line(&imp.text_view, &imp.scrolled, |buffer, end| {
            buffer.insert_with_tags_by_name(end, &format!("{}  ", ev.time), &["time"]);
            buffer.insert_with_tags_by_name(end, &line, &[tag]);
        });
        imp.copy_button.set_sensitive(true);
        imp.clear_button.set_sensitive(true);
    }

    fn set_count(&self, count: usize) {
        self.imp().count.set(count);
        let label = &self.imp().counter_label;
        let number = count.to_string();
        label.set_label(&number);
        let words =
            ngettext("%n connection", "%n connections", count as u32).replace("%n", &number);
        label.set_tooltip_text(Some(&words));
        label.update_property(&[gtk::accessible::Property::Label(&words)]);
    }
}
