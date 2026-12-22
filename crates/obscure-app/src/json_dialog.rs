//! Raw Xray configuration editor with `xray run -test` validation.

use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::glib;
use gtk::glib::clone;
use obscure_core::config::listens_on;
use obscure_core::paths;
use obscure_core::supervisor::{Supervisor, write_config};

use crate::connection::ConnectionManager;
use crate::window::drop_custom_config;

mod imp {
    use super::*;

    #[derive(Debug, Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/talesam/Obscure/ui/json-dialog.ui")]
    pub struct JsonDialog {
        #[template_child]
        pub validate_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub apply_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub reset_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub toast_overlay: TemplateChild<adw::ToastOverlay>,
        #[template_child]
        pub stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub buffer: TemplateChild<gtk::TextBuffer>,
        #[template_child]
        pub result_label: TemplateChild<gtk::Label>,
        pub manager: std::cell::OnceCell<ConnectionManager>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for JsonDialog {
        const NAME: &'static str = "ObscureJsonDialog";
        type Type = super::JsonDialog;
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
    impl JsonDialog {
        #[template_callback]
        fn on_validate_clicked(&self, _b: &gtk::Button) {
            self.obj().validate(false);
        }

        #[template_callback]
        fn on_apply_clicked(&self, _b: &gtk::Button) {
            self.obj().validate(true);
        }

        #[template_callback]
        fn on_reset_clicked(&self, _b: &gtk::Button) {
            let obj = self.obj();
            let Some(m) = self.manager.get() else { return };
            let in_force = m.profiles().config_override;
            let Some(toast) = drop_custom_config(m) else {
                return;
            };
            let edited = obj.text();
            let unsaved = self.buffer.is_modified();
            obj.show_config(m.generated_config_json());
            toast.connect_button_clicked(clone!(
                #[weak]
                obj,
                #[weak]
                m,
                move |_| {
                    let buffer = &obj.imp().buffer;
                    // What the person wrote since then stays.
                    if m.profiles().config_override == in_force && !buffer.is_modified() {
                        obj.show_config(Some(edited.clone()));
                        buffer.set_modified(unsaved);
                    }
                }
            ));
            self.toast_overlay.add_toast(toast);
        }

        #[template_callback]
        fn on_modified_changed(&self, buffer: &gtk::TextBuffer) {
            self.obj().set_can_close(!buffer.is_modified());
        }

        #[template_callback]
        fn on_close_attempt(&self, _dialog: &super::JsonDialog) {
            self.obj().confirm_discard();
        }
    }

    impl ObjectImpl for JsonDialog {}
    impl WidgetImpl for JsonDialog {}
    impl AdwDialogImpl for JsonDialog {}
}

glib::wrapper! {
    pub struct JsonDialog(ObjectSubclass<imp::JsonDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl JsonDialog {
    pub fn new(manager: &ConnectionManager) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        imp.manager.set(manager.clone()).expect("set once");
        manager
            .bind_property("custom_config", &*imp.reset_button, "sensitive")
            .sync_create()
            .build();
        dialog.show_config(
            manager
                .profiles()
                .config_override
                .or_else(|| manager.generated_config_json()),
        );
        dialog
    }

    /// Puts `json` in the editor; without a server there is none to edit.
    fn show_config(&self, json: Option<String>) {
        let imp = self.imp();
        let page = if json.is_some() { "editor" } else { "empty" };
        imp.stack.set_visible_child_name(page);
        imp.validate_button.set_sensitive(json.is_some());
        imp.apply_button.set_sensitive(json.is_some());
        imp.buffer.set_text(&json.unwrap_or_default());
        imp.buffer.set_modified(false);
        imp.result_label.set_visible(false);
    }

    fn confirm_discard(&self) {
        let dialog = adw::AlertDialog::builder()
            .heading(gettext("Discard your changes?"))
            .body(gettext("The configuration you edited was not put to use."))
            .build();
        dialog.add_responses(&[
            ("cancel", &gettext("Cancel")),
            ("discard", &gettext("Discard")),
        ]);
        dialog.set_response_appearance("discard", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        dialog.connect_response(
            Some("discard"),
            clone!(
                #[weak(rename_to = editor)]
                self,
                move |_, _| editor.force_close()
            ),
        );
        dialog.present(Some(self));
    }

    fn text(&self) -> String {
        let b = &self.imp().buffer;
        b.text(&b.start_iter(), &b.end_iter(), false).to_string()
    }

    fn show_result(&self, text: &str, is_error: bool) {
        let label = &self.imp().result_label;
        label.set_label(text);
        label.remove_css_class("error");
        label.remove_css_class("success");
        label.add_css_class(if is_error { "error" } else { "success" });
        label.set_visible(true);
    }

    /// Runs `xray run -test` on the text; on success and `apply`, stores it.
    fn validate(&self, apply: bool) {
        let text = self.text();
        let value: serde_json::Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => {
                self.show_result(
                    &gettext("Not valid JSON: %s").replace("%s", &e.to_string()),
                    true,
                );
                return;
            }
        };
        let imp = self.imp();
        let Some(m) = imp.manager.get() else { return };
        let port = m.profiles().local_port;
        if !listens_on(&value, port) {
            self.show_result(
                &gettext("The configuration needs an inbound on 127.0.0.1 port %s, the local port in Preferences.")
                    .replace("%s", &port.to_string()),
                true,
            );
            return;
        }
        imp.validate_button.set_sensitive(false);
        imp.apply_button.set_sensitive(false);
        let core_dir = paths::core_dir();
        let task = crate::runtime::runtime().spawn(async move {
            let path = paths::cache_dir().join("config-check.json");
            write_config(&path, &value)?;
            let sup = Supervisor::new(core_dir.join("xray"), core_dir);
            let r = sup.test_config(&path).await;
            let _ = std::fs::remove_file(&path);
            r
        });
        glib::spawn_future_local(clone!(
            #[weak(rename_to = dialog)]
            self,
            async move {
                let imp = dialog.imp();
                imp.validate_button.set_sensitive(true);
                imp.apply_button.set_sensitive(true);
                match task.await {
                    Ok(Ok(())) => {
                        if apply {
                            dialog.apply(text);
                        } else {
                            dialog.show_result(
                                &gettext("Configuration accepted by the engine."),
                                false,
                            );
                        }
                    }
                    Ok(Err(e)) => {
                        let msg =
                            gettext("The engine rejected it: %s").replace("%s", &e.to_string());
                        dialog.show_result(&msg, true);
                    }
                    Err(_) => {}
                }
            }
        ));
    }

    fn apply(&self, json: String) {
        let imp = self.imp();
        let Some(m) = imp.manager.get() else { return };
        let message = if m.connected() || m.busy() {
            gettext("Configuration accepted by the engine and in use.")
        } else {
            gettext("Configuration accepted by the engine. It will be used when you connect.")
        };
        if self.text() == json {
            imp.buffer.set_modified(false);
        }
        m.set_config_override(Some(json));
        self.show_result(&message, false);
    }
}
