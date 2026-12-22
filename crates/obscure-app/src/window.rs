use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::{gettext, ngettext};
use gtk::glib::clone;
use gtk::{gio, glib};
use obscure_core::links::looks_like_link;
use obscure_core::sysproxy::env_snippet;

use crate::config::APP_ID;
use crate::connection::{ConnectionManager, stuck_proxy_message};
use crate::humanize::error_message;
use crate::import_dialog::{ImportDialog, ServersBox};
use crate::log_dialog::LogDialog;
use crate::server_dialog::ServerDialog;
use crate::server_object::{LATENCY_FAILED, ServerObject};
use crate::subscription_object::SubscriptionObject;

/// What went wrong, which decides when it no longer matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Failure {
    File,
    Subscription,
    StuckProxy,
    #[default]
    Other,
}

mod imp {
    use super::*;

    #[derive(Debug, Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/talesam/Obscure/ui/window.ui")]
    pub struct ObscureWindow {
        #[template_child]
        pub custom_config_banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub failure_banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub toast_overlay: TemplateChild<adw::ToastOverlay>,
        #[template_child]
        pub stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub status_page: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub status_icon: TemplateChild<gtk::Image>,
        #[template_child]
        pub server_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub flag_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub status_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub traffic_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub progress_bar: TemplateChild<gtk::ProgressBar>,
        #[template_child]
        pub add_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub connect_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub connect_content: TemplateChild<adw::ButtonContent>,
        #[template_child]
        pub mode_group: TemplateChild<adw::ToggleGroup>,
        #[template_child]
        pub local_only_toggle: TemplateChild<adw::Toggle>,
        #[template_child]
        pub route_group: TemplateChild<adw::ToggleGroup>,
        #[template_child]
        pub servers_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub subscriptions_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub subscriptions_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub test_all_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub auto_switch: TemplateChild<gtk::Switch>,

        pub manager: std::cell::OnceCell<ConnectionManager>,
        /// Handlers on the (longer-lived) manager, removed in `dispose`.
        pub manager_handlers: std::cell::RefCell<Vec<glib::SignalHandlerId>>,
        /// What `failure_banner` is about.
        pub failure: std::cell::Cell<Failure>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for ObscureWindow {
        const NAME: &'static str = "ObscureWindow";
        type Type = super::ObscureWindow;
        type ParentType = adw::ApplicationWindow;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
            klass.install_action("win.add-server", None, |win, _, _| {
                win.show_import_dialog(None)
            });
            klass.install_action("win.copy-env", None, |win, _, _| win.copy_env());
            klass.install_action("win.show-log", None, |win, _, _| win.show_log());
            klass.install_action("win.show-connections", None, |win, _, _| {
                win.show_connections()
            });
            klass.install_action("win.import-file", None, |win, _, _| win.import_from_file());
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    #[gtk::template_callbacks]
    impl ObscureWindow {
        #[template_callback]
        fn on_back_to_automatic(&self, _banner: &adw::Banner) {
            if let Some(toast) = drop_custom_config(self.obj().manager()) {
                self.toast_overlay.add_toast(toast);
                // The banner goes away with the focus.
                self.connect_button.grab_focus();
            }
        }

        #[template_callback]
        fn on_failure_closed(&self, banner: &adw::Banner) {
            banner.set_revealed(false);
        }

        #[template_callback]
        fn on_connect_clicked(&self, _button: &gtk::Button) {
            self.obj().manager().toggle();
        }

        #[template_callback]
        fn on_mode_changed(&self, _pspec: glib::ParamSpec, _group: &adw::ToggleGroup) {
            if let Some(name) = self.mode_group.active_name() {
                self.obj().manager().set_apply_mode_from_ui(&name);
            }
        }

        #[template_callback]
        fn on_route_changed(&self, _pspec: glib::ParamSpec, _group: &adw::ToggleGroup) {
            if let Some(name) = self.route_group.active_name() {
                self.obj().manager().set_route_preset_from_ui(&name);
            }
        }

        #[template_callback]
        fn on_test_all_clicked(&self, _b: &gtk::Button) {
            // The button goes insensitive during the test; the results come up
            // in the list.
            if self.obj().gets_focus_visible() {
                self.servers_list
                    .child_focus(gtk::DirectionType::TabForward);
            }
            self.obj().manager().test_all_latency();
        }

        #[template_callback]
        fn on_auto_toggled(&self, _pspec: glib::ParamSpec, switch: &gtk::Switch) {
            self.obj()
                .manager()
                .set_auto_select_from_ui(switch.is_active());
        }

        #[template_callback]
        fn on_server_activated(&self, row: &gtk::ListBoxRow, _list: &gtk::ListBox) {
            let manager = self.obj().manager().clone();
            let server = u32::try_from(row.index())
                .ok()
                .and_then(|i| manager.servers().item(i))
                .and_downcast::<ServerObject>();
            if let Some(server) = server {
                manager.select_server(&server.id());
            }
        }
    }

    impl ObjectImpl for ObscureWindow {
        fn constructed(&self) {
            self.parent_constructed();
            let obj = self.obj();
            self.status_page
                .set_icon_name(Some(&format!("{APP_ID}-symbolic")));
            obj.bind_settings();
            obj.setup_paste_shortcut();
        }

        fn dispose(&self) {
            if let Some(m) = self.manager.get() {
                for id in self.manager_handlers.take() {
                    glib::signal::signal_handler_disconnect(m, id);
                }
            }
        }
    }

    impl WidgetImpl for ObscureWindow {}
    impl WindowImpl for ObscureWindow {}
    impl ApplicationWindowImpl for ObscureWindow {}
    impl AdwApplicationWindowImpl for ObscureWindow {}
}

glib::wrapper! {
    pub struct ObscureWindow(ObjectSubclass<imp::ObscureWindow>)
        @extends gtk::Widget, gtk::Window, gtk::ApplicationWindow, adw::ApplicationWindow,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
                    gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl ObscureWindow {
    pub fn new<P: IsA<gtk::Application>>(application: &P, manager: &ConnectionManager) -> Self {
        let win: Self = glib::Object::builder()
            .property("application", application)
            .build();
        win.imp()
            .manager
            .set(manager.clone())
            .expect("manager set once");
        win.bind_manager();
        win
    }

    fn manager(&self) -> &ConnectionManager {
        self.imp().manager.get().expect("manager is set in new()")
    }

    /// Persists window geometry in the gschema.
    fn bind_settings(&self) {
        let settings = gio::Settings::new(APP_ID);
        settings.bind("window-width", self, "default-width").build();
        settings
            .bind("window-height", self, "default-height")
            .build();
        settings.bind("window-maximized", self, "maximized").build();
    }

    /// Ctrl+V anywhere in the window imports a link from the clipboard.
    fn setup_paste_shortcut(&self) {
        let controller = gtk::ShortcutController::new();
        controller.set_scope(gtk::ShortcutScope::Global);
        let action = gtk::CallbackAction::new(|widget, _| {
            let win = widget.downcast_ref::<ObscureWindow>().expect("window");
            // Do not steal Ctrl+V from text fields.
            if GtkWindowExt::focus(win)
                .is_some_and(|f| f.is::<gtk::Text>() || f.is::<gtk::TextView>())
            {
                return glib::Propagation::Proceed;
            }
            tracing::debug!("Ctrl+V shortcut triggered");
            win.import_from_clipboard();
            glib::Propagation::Stop
        });
        controller.add_shortcut(gtk::Shortcut::new(
            gtk::ShortcutTrigger::parse_string("<Control>v"),
            Some(action),
        ));
        self.add_controller(controller);
    }

    fn import_from_clipboard(&self) {
        let clipboard = self.clipboard();
        glib::spawn_future_local(clone!(
            #[weak(rename_to = win)]
            self,
            async move {
                match clipboard.read_text_future().await {
                    Ok(Some(text))
                        if looks_like_link(&text)
                            || text.lines().any(looks_like_link)
                            || obscure_core::profile::looks_like_subscription_url(&text) =>
                    {
                        win.show_import_dialog(Some(&text));
                    }
                    _ => win.toast(&gettext("The clipboard does not contain a server link.")),
                }
            }
        ));
    }

    /// Opens the import dialog with text handed over by the system
    /// (URL scheme handler or file).
    pub fn import_text(&self, text: &str) {
        self.show_import_dialog(Some(text));
    }

    fn show_connections(&self) {
        crate::connections_dialog::ConnectionsDialog::new(self.manager()).present(Some(self));
    }

    fn show_log(&self) {
        LogDialog::new(self.manager()).present(Some(self));
    }

    fn import_from_file(&self) {
        let filter = gtk::FileFilter::new();
        filter.set_name(Some(&gettext("Text files")));
        filter.add_mime_type("text/plain");
        filter.add_pattern("*.txt");
        filter.add_pattern("*.json");
        let filters = gio::ListStore::new::<gtk::FileFilter>();
        filters.append(&filter);
        let dialog = gtk::FileDialog::builder()
            .title(gettext("Import servers from a file"))
            .modal(true)
            .filters(&filters)
            .build();
        dialog.open(
            Some(self),
            gio::Cancellable::NONE,
            clone!(
                #[weak(rename_to = win)]
                self,
                move |result| {
                    let Ok(file) = result else { return };
                    glib::spawn_future_local(async move {
                        match read_up_to(&file, MAX_IMPORT_FILE).await {
                            Ok(Some(bytes)) => {
                                win.hide_failure(Failure::File);
                                win.show_import_dialog(Some(&String::from_utf8_lossy(&bytes)));
                            }
                            Ok(None) => win.show_failure(Failure::File, &file_too_large_message()),
                            Err(e) => {
                                tracing::warn!("cannot read file: {e}");
                                win.show_failure(
                                    Failure::File,
                                    &gettext("Could not read that file."),
                                );
                            }
                        }
                    });
                }
            ),
        );
    }

    fn show_server_details(&self, id: &str) {
        let Some(dialog) = ServerDialog::new(self.manager(), id) else {
            return;
        };
        dialog.connect_closure(
            "remove-requested",
            false,
            glib::closure_local!(
                #[weak(rename_to = win)]
                self,
                move |_d: ServerDialog, id: String| {
                    let name = win
                        .manager()
                        .server_entry(&id)
                        .map(|e| e.server.name)
                        .unwrap_or_default();
                    win.confirm_remove(&id, &name);
                }
            ),
        );
        dialog.present(Some(self));
    }

    fn show_import_dialog(&self, prefill: Option<&str>) {
        tracing::debug!("opening import dialog (prefilled: {})", prefill.is_some());
        let open = self
            .dialogs()
            .iter::<adw::Dialog>()
            .flatten()
            .find_map(|dialog| dialog.downcast::<ImportDialog>().ok());
        if let (Some(dialog), Some(text)) = (open, prefill) {
            dialog.add_text(text);
            return;
        }
        let dialog = match prefill {
            Some(text) => ImportDialog::with_text(text),
            None => ImportDialog::new(),
        };
        dialog.connect_closure(
            "subscription-url",
            false,
            glib::closure_local!(
                #[weak(rename_to = win)]
                self,
                move |_dialog: ImportDialog, url: String| {
                    win.hide_failure(Failure::Subscription);
                    let progress = plain_toast(&downloading_subscription_message());
                    progress.set_timeout(0);
                    win.imp().toast_overlay.add_toast(progress.clone());
                    win.manager().add_subscription_url(
                        url,
                        clone!(
                            #[weak]
                            win,
                            move |result| {
                                progress.dismiss();
                                win.subscription_finished(result.map(added_message));
                            }
                        ),
                    );
                }
            ),
        );
        dialog.connect_closure(
            "servers-parsed",
            false,
            glib::closure_local!(
                #[weak(rename_to = win)]
                self,
                move |_dialog: ImportDialog, servers: ServersBox| {
                    let added = win.manager().add_servers(servers.0);
                    win.toast(&added_message(added));
                }
            ),
        );
        dialog.present(Some(self));
    }

    fn copy_env(&self) {
        self.clipboard()
            .set_text(&env_snippet(self.manager().profiles().local_port));
        self.toast(&gettext(
            "Environment variables copied. Paste them in a terminal.",
        ));
    }

    pub fn toast(&self, text: &str) {
        self.imp().toast_overlay.add_toast(plain_toast(text));
    }

    /// Shows `text` whole until the person closes it or it no longer matters.
    fn show_failure(&self, failure: Failure, text: &str) {
        let banner = &self.imp().failure_banner;
        self.imp().failure.set(failure);
        banner.set_title(text);
        banner.set_revealed(true);
        self.announce(text, gtk::AccessibleAnnouncementPriority::Medium);
    }

    /// Shows a failure the connection told of.
    fn show_connection_failure(&self, text: &str) {
        let failure = if text == stuck_proxy_message() {
            Failure::StuckProxy
        } else {
            Failure::Other
        };
        self.show_failure(failure, text);
    }

    fn hide_failure(&self, failure: Failure) {
        if self.imp().failure.get() == failure {
            self.imp().failure_banner.set_revealed(false);
        }
    }

    fn subscription_finished(&self, result: Result<String, obscure_core::Error>) {
        match result {
            Ok(message) => self.toast(&message),
            Err(e) => self.show_failure(Failure::Subscription, &error_message(&e)),
        }
    }

    /// The page shown changed and took the focus with it.
    fn focus_page(&self) {
        if let Some(dialog) = self.visible_dialog() {
            // It gives the focus back to what had it, which is gone.
            dialog.connect_closed(clone!(
                #[weak(rename_to = win)]
                self,
                move |_| {
                    glib::idle_add_local_once(move || win.focus_page());
                }
            ));
            return;
        }
        // What has it outside the page stays in use. A toast is no place for it:
        // one with the focus never goes away.
        let kept = GtkWindowExt::focus(self)
            .is_some_and(|widget| !widget.is_ancestor(&*self.imp().toast_overlay));
        if kept {
            return;
        }
        if self.manager().has_servers() {
            self.imp().connect_button.grab_focus();
        } else {
            self.imp().add_button.grab_focus();
        }
    }

    /// Wires manager properties to widgets.
    fn bind_manager(&self) {
        let imp = self.imp();
        let m = self.manager();

        let update_shown = |win: &Self| {
            win.manager()
                .set_shown(win.is_mapped() && !win.is_suspended());
        };
        self.connect_map(update_shown);
        self.connect_unmap(update_shown);
        self.connect_suspended_notify(update_shown);

        m.bind_property("selected_name", &*imp.server_label, "label")
            .sync_create()
            .build();
        m.bind_property("selected_flag", &*imp.flag_label, "label")
            .sync_create()
            .build();
        m.bind_property("selected_flag", &*imp.flag_label, "visible")
            .transform_to(|_, f: String| Some(!f.is_empty()))
            .sync_create()
            .build();
        m.bind_property("status_text", &*imp.status_label, "label")
            .sync_create()
            .build();
        let spoken = std::cell::RefCell::new(m.status_text());
        let status_handler = m.connect_status_text_notify(clone!(
            #[weak(rename_to = win)]
            self,
            move |m| {
                // The progress of a download would speak without end.
                let status = m.status_text();
                if !m.progress_visible() && spoken.replace(status.clone()) != status {
                    win.announce(&status, gtk::AccessibleAnnouncementPriority::Medium);
                }
            }
        ));
        imp.manager_handlers.borrow_mut().push(status_handler);
        m.bind_property("traffic_text", &*imp.traffic_label, "label")
            .sync_create()
            .build();
        m.bind_property("traffic_text", &*imp.traffic_label, "visible")
            .transform_to(|_, t: String| Some(!t.is_empty()))
            .sync_create()
            .build();
        m.bind_property("progress", &*imp.progress_bar, "fraction")
            .sync_create()
            .build();
        m.bind_property("progress_visible", &*imp.progress_bar, "visible")
            .sync_create()
            .build();
        m.bind_property("has_servers", &*imp.stack, "visible-child-name")
            .transform_to(|_, has: bool| Some(if has { "main" } else { "empty" }))
            .sync_create()
            .build();
        imp.stack.connect_visible_child_notify(clone!(
            #[weak(rename_to = win)]
            self,
            move |_| win.focus_page()
        ));
        m.bind_property("apply_mode", &*imp.mode_group, "active-name")
            .sync_create()
            .build();
        m.bind_property("local_port", &*imp.local_only_toggle, "tooltip")
            .transform_to(|_, port: u32| Some(local_only_tooltip(port)))
            .sync_create()
            .build();
        m.bind_property("route_preset", &*imp.route_group, "active-name")
            .sync_create()
            .build();

        let update_button = clone!(
            #[weak(rename_to = win)]
            self,
            move |m: &ConnectionManager| win.update_connect_button(m)
        );
        let handlers = [
            m.connect_connected_notify(update_button.clone()),
            m.connect_wanted_notify(update_button.clone()),
        ];
        imp.manager_handlers.borrow_mut().extend(handlers);
        update_button(m);

        m.connect_closure(
            "failed",
            false,
            glib::closure_local!(
                #[weak(rename_to = win)]
                self,
                move |m: ConnectionManager| {
                    // The status line already shows why a connection failed.
                    if let Some(msg) = m.last_error()
                        && msg != m.status_text()
                    {
                        win.show_connection_failure(&msg);
                    }
                }
            ),
        );

        m.connect_closure(
            "proxy-settled",
            false,
            glib::closure_local!(
                #[weak(rename_to = win)]
                self,
                move |_m: ConnectionManager| win.hide_failure(Failure::StuckProxy)
            ),
        );

        if let Some(msg) = m.take_startup_warning() {
            self.show_connection_failure(&msg);
        }

        imp.servers_list.bind_model(
            Some(m.servers()),
            clone!(
                #[weak(rename_to = win)]
                self,
                #[upgrade_or_panic]
                move |item| win.build_server_row(item)
            ),
        );
        imp.subscriptions_list.bind_model(
            Some(m.subscriptions()),
            clone!(
                #[weak(rename_to = win)]
                self,
                #[upgrade_or_panic]
                move |item| win.build_subscription_row(item)
            ),
        );
        m.bind_property("custom_config", &*imp.custom_config_banner, "revealed")
            .sync_create()
            .build();
        m.bind_property("has_subscriptions", &*imp.subscriptions_group, "visible")
            .sync_create()
            .build();
        m.bind_property("auto_select", &*imp.auto_switch, "active")
            .sync_create()
            .build();
        m.bind_property("testing", &*imp.test_all_button, "sensitive")
            .invert_boolean()
            .sync_create()
            .build();
    }

    fn build_subscription_row(&self, item: &glib::Object) -> gtk::Widget {
        let sub = item
            .downcast_ref::<SubscriptionObject>()
            .expect("SubscriptionObject");
        let row = adw::ActionRow::builder().use_markup(false).build();
        sub.bind_property("name", &row, "title")
            .sync_create()
            .build();
        sub.bind_property("subtitle", &row, "subtitle")
            .sync_create()
            .build();

        let bar = gtk::LevelBar::builder()
            .min_value(0.0)
            .max_value(1.0)
            .valign(gtk::Align::Center)
            .width_request(72)
            .build();
        // GTK's own offsets color a full bar as good.
        for offset in [
            gtk::LEVEL_BAR_OFFSET_LOW,
            gtk::LEVEL_BAR_OFFSET_HIGH,
            gtk::LEVEL_BAR_OFFSET_FULL,
        ] {
            bar.remove_offset_value(Some(offset));
        }
        bar.add_css_class("obscure-quota");
        let update_colors = clone!(
            #[weak]
            bar,
            #[weak]
            row,
            move |s: &SubscriptionObject| {
                let level = s.quota_level();
                for class in ["warning", "error"] {
                    set_css_class(&bar, class, level == class);
                }
                set_css_class(&row, "obscure-expired", s.expired());
            }
        );
        sub.connect_quota_level_notify(update_colors.clone());
        sub.connect_expired_notify(update_colors.clone());
        update_colors(sub);
        sub.bind_property("fraction", &bar, "value")
            .sync_create()
            .build();
        sub.bind_property("has_quota", &bar, "visible")
            .sync_create()
            .build();
        name_after(&bar, gettext("Data used"), sub);
        row.add_suffix(&bar);

        let spinner = adw::Spinner::new();
        sub.bind_property("updating", &spinner, "visible")
            .sync_create()
            .build();
        row.add_suffix(&spinner);

        let update = gtk::Button::builder()
            .icon_name("view-refresh-symbolic")
            .tooltip_text(gettext("Update now"))
            .valign(gtk::Align::Center)
            .css_classes(["flat"])
            .build();
        sub.bind_property("updating", &update, "visible")
            .invert_boolean()
            .sync_create()
            .build();
        name_after(&update, gettext("Update now"), sub);
        let id = sub.id();
        update.connect_clicked(clone!(
            #[weak(rename_to = win)]
            self,
            move |_| {
                win.hide_failure(Failure::Subscription);
                win.manager().update_subscription(
                    id.clone(),
                    clone!(
                        #[weak]
                        win,
                        move |result| {
                            win.subscription_finished(result.map(subscription_updated_message));
                        }
                    ),
                );
            }
        ));
        row.add_suffix(&update);

        let remove = gtk::Button::builder()
            .icon_name("user-trash-symbolic")
            .tooltip_text(gettext("Remove subscription"))
            .valign(gtk::Align::Center)
            .css_classes(["flat"])
            .build();
        name_after(&remove, gettext("Remove subscription"), sub);
        remove.connect_clicked(clone!(
            #[weak(rename_to = win)]
            self,
            #[weak]
            sub,
            move |_| win.confirm_remove_subscription(&sub.id(), &sub.name())
        ));
        row.add_suffix(&remove);
        row.upcast()
    }

    fn confirm_remove_subscription(&self, id: &str, name: &str) {
        let id = id.to_owned();
        confirm(
            self,
            &gettext("Remove “%s” and all its servers?").replace("%s", name),
            &gettext("You can add the subscription again later by pasting its address."),
            &gettext("Remove"),
            clone!(
                #[weak(rename_to = win)]
                self,
                move || win.manager().remove_subscription(&id)
            ),
        );
    }

    fn update_connect_button(&self, m: &ConnectionManager) {
        let imp = self.imp();
        // While it disconnects the button already offers the next connection.
        let connected = m.connected() && m.wanted();
        let (label, icon, status_icon, css_add, css_remove) = if connected {
            (
                gettext("Disconnect"),
                "network-vpn-disabled-symbolic",
                "network-vpn-symbolic",
                "destructive-action",
                "suggested-action",
            )
        } else if m.wanted() {
            (
                gettext("Cancel"),
                "process-stop-symbolic",
                "network-vpn-acquiring-symbolic",
                "destructive-action",
                "suggested-action",
            )
        } else {
            (
                gettext("Connect"),
                "network-vpn-symbolic",
                "network-vpn-disconnected-symbolic",
                "suggested-action",
                "destructive-action",
            )
        };
        imp.connect_content.set_label(&label);
        imp.connect_content.set_icon_name(icon);
        imp.status_icon.set_icon_name(Some(status_icon));
        imp.connect_button.remove_css_class(css_remove);
        imp.connect_button.add_css_class(css_add);
        if connected {
            imp.status_icon.remove_css_class("dim-label");
            imp.status_icon.add_css_class("success");
        } else {
            imp.status_icon.remove_css_class("success");
            imp.status_icon.add_css_class("dim-label");
        }
    }

    fn build_server_row(&self, item: &glib::Object) -> gtk::Widget {
        let server = item.downcast_ref::<ServerObject>().expect("ServerObject");
        let row = adw::ActionRow::builder()
            .activatable(true)
            .use_markup(false)
            .build();
        server
            .bind_property("name", &row, "title")
            .sync_create()
            .build();
        server
            .bind_property("subtitle", &row, "subtitle")
            .sync_create()
            .build();

        let flag = gtk::Label::builder()
            .valign(gtk::Align::Center)
            .css_classes(["obscure-flag"])
            .build();
        let update_flag = clone!(
            #[weak(rename_to = list)]
            self.imp().servers_list,
            #[weak]
            flag,
            move |s: &ServerObject| {
                let emoji = s.flag();
                if emoji.is_some() {
                    list.add_css_class("obscure-has-flags");
                }
                flag.set_label(&emoji.unwrap_or_default());
            }
        );
        server.connect_country_notify(update_flag.clone());
        update_flag(server);
        row.add_prefix(&flag);

        let latency = gtk::Label::builder()
            .valign(gtk::Align::Center)
            .css_classes(["caption", "numeric", "obscure-latency"])
            .build();
        let update_badge = clone!(
            #[weak]
            latency,
            move |s: &ServerObject| match ServerObject::latency_badge(s.latency_ms()) {
                Some((text, class)) => {
                    latency.set_label(&text);
                    let failure = (s.latency_ms() == LATENCY_FAILED).then(no_answer_message);
                    latency.set_tooltip_text(failure.as_deref());
                    latency.update_property(&[gtk::accessible::Property::Label(
                        failure.as_deref().unwrap_or(&text),
                    )]);
                    for c in ["success", "warning", "error", "dim-label"] {
                        latency.remove_css_class(c);
                    }
                    latency.add_css_class(class);
                    latency.set_visible(true);
                }
                None => latency.set_visible(false),
            }
        );
        server.connect_latency_ms_notify(update_badge.clone());
        update_badge(server);
        row.add_suffix(&latency);

        let check = gtk::Image::from_icon_name("object-select-symbolic");
        server
            .bind_property("selected", &check, "visible")
            .sync_create()
            .build();
        row.add_suffix(&check);
        let update_selected = clone!(
            #[weak]
            row,
            move |s: &ServerObject| {
                row.upcast_ref::<gtk::ListBoxRow>()
                    .update_state(&[gtk::accessible::State::Selected(Some(s.selected()))]);
            }
        );
        server.connect_selected_notify(update_selected.clone());
        // The list clears the state of a row it takes in.
        row.connect_map(clone!(
            #[weak]
            server,
            move |_| update_selected(&server)
        ));

        let details = gtk::Button::builder()
            .icon_name("view-more-symbolic")
            .tooltip_text(gettext("Server details"))
            .valign(gtk::Align::Center)
            .css_classes(["flat"])
            .build();
        name_after(&details, gettext("Server details"), server);
        let id = server.id();
        details.connect_clicked(clone!(
            #[weak(rename_to = win)]
            self,
            move |_| win.show_server_details(&id)
        ));
        row.add_suffix(&details);
        row.upcast()
    }

    fn confirm_remove(&self, id: &str, name: &str) {
        tracing::debug!("confirm removal of {id}");
        let id = id.to_owned();
        confirm(
            self,
            &gettext("Remove “%s”?").replace("%s", name),
            &gettext("You can add it again later by pasting its link."),
            &gettext("Remove"),
            clone!(
                #[weak(rename_to = win)]
                self,
                move || win.manager().remove_server(&id)
            ),
        );
    }
}

/// Asks before `proceed` does what cannot be undone. Enter cancels.
pub fn confirm(
    parent: &impl IsA<gtk::Widget>,
    heading: &str,
    body: &str,
    action: &str,
    proceed: impl Fn() + 'static,
) {
    let dialog = adw::AlertDialog::new(Some(heading), Some(body));
    dialog.add_responses(&[("cancel", &gettext("Cancel")), ("proceed", action)]);
    dialog.set_response_appearance("proceed", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    // In a narrow window the first button from the top has it otherwise.
    dialog.set_focus(dialog.default_widget().as_ref());
    dialog.connect_response(Some("proceed"), move |_, _| proceed());
    dialog.present(Some(parent));
}

fn set_css_class(widget: &impl IsA<gtk::Widget>, class: &str, on: bool) {
    if on {
        widget.add_css_class(class);
    } else {
        widget.remove_css_class(class);
    }
}

/// Names `widget` for assistive technology after `what` it does and the item
/// of its row.
fn name_after(widget: &impl IsA<gtk::Accessible>, what: String, item: &impl IsA<glib::Object>) {
    let widget = widget.as_ref().downgrade();
    let update = move |item: &glib::Object| {
        if let Some(widget) = widget.upgrade() {
            let name = format!("{what}: {}", item.property::<String>("name"));
            widget.update_property(&[gtk::accessible::Property::Label(&name)]);
        }
    };
    update(item.upcast_ref());
    item.connect_notify_local(Some("name"), move |item, _| update(item.upcast_ref()));
}

fn no_answer_message() -> String {
    gettext("The server did not respond to the latency test.")
}

pub fn plain_toast(text: &str) -> adw::Toast {
    adw::Toast::builder().title(text).use_markup(false).build()
}

/// Goes back to the generated configuration; the toast can undo it. `None`
/// when no custom one was in force.
pub fn drop_custom_config(manager: &ConnectionManager) -> Option<adw::Toast> {
    let json = manager.set_config_override(None)?;
    let toast = plain_toast(&gettext("Back to the automatic configuration."));
    toast.set_button_label(Some(&gettext("Undo")));
    toast.set_timeout(20);
    toast.connect_button_clicked(clone!(
        #[weak]
        manager,
        move |_| {
            // One set after that wins.
            if !manager.custom_config() {
                manager.set_config_override(Some(json.clone()));
            }
        }
    ));
    Some(toast)
}

/// Largest file accepted by "Import from file" (same cap as subscriptions).
const MAX_IMPORT_FILE: usize = obscure_core::subscription::MAX_BODY_SIZE;

/// The contents of `file`, or `None` past `limit` bytes. The size a file
/// declares may be missing or wrong.
async fn read_up_to(file: &gio::File, limit: usize) -> Result<Option<Vec<u8>>, glib::Error> {
    let stream = file.read_future(glib::Priority::DEFAULT).await?;
    let (mut bytes, read, error) = stream
        .read_all_future(vec![0; limit + 1], glib::Priority::DEFAULT)
        .await
        .map_err(|(_, e)| e)?;
    if let Some(error) = error {
        return Err(error);
    }
    bytes.truncate(read);
    Ok((read <= limit).then_some(bytes))
}

fn file_too_large_message() -> String {
    gettext("That file is too large to be a list of servers.")
}

fn local_only_tooltip(port: u32) -> String {
    gettext("Nothing changes on the system. Point the programs you want at 127.0.0.1:%s.")
        .replace("%s", &port.to_string())
}

/// Toast text after an import. Kept out of macros so xgettext sees it.
fn added_message(added: usize) -> String {
    if added == 0 {
        gettext("These servers were already added.")
    } else {
        ngettext("%n server added.", "%n servers added.", added as u32)
            .replace("%n", &added.to_string())
    }
}

fn downloading_subscription_message() -> String {
    gettext("Downloading the subscription…")
}

fn subscription_updated_message(n: usize) -> String {
    ngettext(
        "Subscription updated: %n server.",
        "Subscription updated: %n servers.",
        n as u32,
    )
    .replace("%n", &n.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reading_stops_at_the_limit() {
        // Like a pipe or a file in /proc, /dev/zero declares no size.
        for (path, limit, read) in [
            (
                concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"),
                1 << 20,
                true,
            ),
            (
                concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"),
                10,
                false,
            ),
            ("/dev/zero", 1 << 20, false),
        ] {
            let contents = glib::MainContext::new()
                .block_on(read_up_to(&gio::File::for_path(path), limit))
                .unwrap();
            assert_eq!(contents.is_some(), read, "{path} up to {limit}");
        }
    }
}
