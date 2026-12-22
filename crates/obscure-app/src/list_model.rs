//! Changes a list model in place, so the rows on screen keep their widgets,
//! the keyboard focus and the scroll position.

use std::collections::HashSet;

use gtk::gio;
use gtk::glib;
use gtk::prelude::*;

/// Makes `store` hold exactly `wanted`, touching only what differs.
pub fn sync(store: &gio::ListStore, wanted: &[glib::Object]) {
    let keep: HashSet<&glib::Object> = wanted.iter().collect();
    store.retain(|object| keep.contains(object));
    let kept: HashSet<glib::Object> = store.iter().flatten().collect();
    let mut at = 0;
    while at < wanted.len() {
        let position = at as u32;
        let object = &wanted[at];
        if store.item(position).as_ref() == Some(object) {
            at += 1;
        } else if store.item(position + 1).as_ref() == Some(object) {
            // The current one goes further down.
            store.remove(position);
            at += 1;
        } else if kept.contains(object) {
            if let Some(from) = store.find(object) {
                store.remove(from);
            }
            store.insert(position, object);
            at += 1;
        } else {
            let new = wanted[at..]
                .iter()
                .take_while(|o| !kept.contains(*o))
                .count();
            store.splice(position, 0, &wanted[at..at + new]);
            at += new;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server_object::ServerObject;

    /// Rows on screen that a change removed or replaced.
    fn rows_touched(before: &str, after: &str) -> u32 {
        let objects: Vec<(char, glib::Object)> = ('a'..='z')
            .map(|c| (c, glib::Object::new::<ServerObject>().upcast()))
            .collect();
        let pick = |names: &str| -> Vec<glib::Object> {
            names
                .chars()
                .map(|n| objects[(n as u8 - b'a') as usize].1.clone())
                .collect()
        };
        let store = gio::ListStore::new::<ServerObject>();
        sync(&store, &pick(before));
        let removed = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = removed.clone();
        store.connect_items_changed(move |_, _, n, _| count.set(count.get() + n));
        sync(&store, &pick(after));
        let held: Vec<glib::Object> = store.iter().flatten().collect();
        assert_eq!(held, pick(after), "{before} to {after}");
        removed.get()
    }

    #[test]
    fn only_changed_rows_touched() {
        for (before, after, touched) in [
            ("abcdef", "abcdef", 0),
            ("abcdef", "abxcdeyzf", 0),
            ("abcdef", "acdf", 2),
            ("abcdef", "xacyf", 3),
            ("abcdef", "abfcde", 1),
            ("abcdef", "acdefb", 1),
            ("abcdef", "bcafed", 3),
            ("", "abc", 0),
            ("abc", "", 3),
            ("abc", "xyz", 3),
        ] {
            assert_eq!(rows_touched(before, after), touched, "{before} to {after}");
        }
    }
}
