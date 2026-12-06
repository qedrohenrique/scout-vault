//! Drag and drop inside the vault: items into folders and folders into
//! other folders.
//!
//! In Bitwarden the folder hierarchy is just the name: "Work/Clients" lives
//! inside "Work". Moving a folder means renaming it and its subfolders.

use gpui_kit::assets::IconName;
use gpui_kit::component::*;
use gpui_kit::prelude::*;
use gpui_kit::*;
use scout_vault_core::vault::Folder;

/// A list item being dragged.
#[derive(Clone, Debug)]
pub struct DraggedItem {
    pub id: String,
    pub name: String,
    pub icon: crate::item_icons::ItemIcon,
}

/// A sidebar folder being dragged.
#[derive(Clone, Debug)]
pub struct DraggedFolder {
    pub id: String,
    pub name: String,
}

/// What shows up under the cursor while dragging.
pub struct DragPreview {
    icon: crate::item_icons::ItemIcon,
    label: SharedString,
}

impl DragPreview {
    pub fn item(item: &DraggedItem, cx: &mut App) -> Entity<Self> {
        cx.new(|_| Self {
            icon: item.icon,
            label: item.name.clone().into(),
        })
    }

    pub fn folder(folder: &DraggedFolder, cx: &mut App) -> Entity<Self> {
        cx.new(|_| Self {
            icon: IconName::Folder.into(),
            label: folder.name.clone().into(),
        })
    }
}

impl Render for DragPreview {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        h_flex()
            .gap_2()
            .px_2p5()
            .py_1()
            .max_w(px(240.))
            .rounded(theme.radius)
            .border_1()
            .border_color(crate::appearance::accent(cx))
            .bg(theme.popover)
            .text_color(theme.popover_foreground)
            .text_sm()
            .shadow_md()
            .opacity(0.95)
            .child(Icon::new(self.icon).small())
            .child(div().truncate().child(self.label.clone()))
    }
}

/// A folder row in the sidebar, already with the hierarchy indentation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderRow {
    pub id: String,
    /// Displayed name (without the parent folder's path).
    pub label: String,
    /// How many parent folders exist above it.
    pub depth: usize,
}

/// Folders in tree order, alphabetical. A name "A/B" goes inside "A" when "A"
/// exists; if it doesn't, it shows up with the full name.
pub fn folder_rows(folders: &[Folder]) -> Vec<FolderRow> {
    folder_rows_ordered(folders, &[])
}

/// Folders in tree order, siblings in the order the person chose (`order`: folder
/// ids, kept on this computer; Bitwarden folders have no order). Folders missing
/// from `order` (new ones) go after the ordered ones, alphabetically.
pub fn folder_rows_ordered(folders: &[Folder], order: &[String]) -> Vec<FolderRow> {
    let mut rows = Vec::with_capacity(folders.len());
    push_children(folders, order, None, &mut rows);
    rows
}

fn push_children(
    folders: &[Folder],
    order: &[String],
    parent: Option<&str>,
    rows: &mut Vec<FolderRow>,
) {
    for folder in siblings(folders, order, parent) {
        let (depth, label, _) = place_of(folders, folder);
        rows.push(FolderRow {
            id: folder.id.clone(),
            label,
            depth,
        });
        push_children(folders, order, Some(&folder.id), rows);
    }
}

/// The folders whose closest existing parent is `parent` (`None` = top level),
/// in display order.
fn siblings<'a>(folders: &'a [Folder], order: &[String], parent: Option<&str>) -> Vec<&'a Folder> {
    let mut found: Vec<&Folder> = folders
        .iter()
        .filter(|f| place_of(folders, f).2.as_deref() == parent)
        .collect();
    found.sort_by_key(|f| {
        (
            order
                .iter()
                .position(|id| *id == f.id)
                .unwrap_or(usize::MAX),
            place_of(folders, f).1.to_lowercase(),
        )
    });
    found
}

/// Moves a folder one place up (`up`) or down among its siblings. Returns the new
/// order of every folder, or `None` if it's already first/last.
pub fn reorder_folder(
    folders: &[Folder],
    order: &[String],
    folder_id: &str,
    up: bool,
) -> Option<Vec<String>> {
    let folder = folders.iter().find(|f| f.id == folder_id)?;
    let parent = place_of(folders, folder).2;
    let mut group: Vec<String> = siblings(folders, order, parent.as_deref())
        .into_iter()
        .map(|f| f.id.clone())
        .collect();
    let at = group.iter().position(|id| id == folder_id)?;
    let to = if up { at.checked_sub(1)? } else { at + 1 };
    if to >= group.len() {
        return None;
    }
    group.swap(at, to);
    // Every folder in its current place, with this group's new order: the order
    // is complete from now on, so the other groups don't move.
    let mut next = Vec::with_capacity(folders.len());
    for row in folder_rows_ordered(folders, order) {
        if group.contains(&row.id) {
            if !next.iter().any(|id| group.contains(id)) {
                next.extend(group.iter().cloned());
            }
        } else {
            next.push(row.id);
        }
    }
    Some(next)
}

/// Can move up / down among its siblings.
pub fn can_reorder(folders: &[Folder], order: &[String], folder_id: &str) -> (bool, bool) {
    (
        reorder_folder(folders, order, folder_id, true).is_some(),
        reorder_folder(folders, order, folder_id, false).is_some(),
    )
}

/// (depth, name relative to the closest existing parent folder, that parent's id)
fn place_of(folders: &[Folder], folder: &Folder) -> (usize, String, Option<String>) {
    let name = folder.name.as_str();
    let mut depth = 0;
    let mut parent = None;
    for (i, _) in name.match_indices('/') {
        let prefix = &name[..i];
        if let Some(p) = folders
            .iter()
            .find(|f| f.id != folder.id && f.name == prefix)
        {
            depth += 1;
            parent = Some((i, p.id.clone()));
        }
    }
    match parent {
        Some((i, id)) => (depth, name[i + 1..].to_owned(), Some(id)),
        None => (depth, name.to_owned(), None),
    }
}

/// Why a folder can't go where it was dropped.
#[derive(Debug, PartialEq, Eq)]
pub enum MoveError {
    IntoItself,
    NameTaken(String),
}

impl MoveError {
    pub fn message(&self) -> String {
        match self {
            Self::IntoItself => t!("dnd.into_itself").into(),
            Self::NameTaken(name) => t!("dnd.name_taken", name = name),
        }
    }
}

/// New names to move the `moving` folder (with its subfolders) into
/// `target` (`None` = top level). Empty list: it is already there.
pub fn move_folder(
    folders: &[Folder],
    moving: &str,
    target: Option<&str>,
) -> Result<Vec<(String, String)>, MoveError> {
    let Some(folder) = folders.iter().find(|f| f.id == moving) else {
        return Ok(Vec::new());
    };
    let old = folder.name.as_str();
    let target_name = match target {
        Some(t) => match folders.iter().find(|f| f.id == t) {
            Some(f) => Some(f.name.as_str()),
            None => return Ok(Vec::new()),
        },
        None => None,
    };
    if let Some(t) = target_name {
        if t == old || t.starts_with(&format!("{old}/")) {
            return Err(MoveError::IntoItself);
        }
    }
    let (_, label, _) = place_of(folders, folder);
    let new = match target_name {
        Some(t) => format!("{t}/{label}"),
        None => label,
    };
    if new == old {
        return Ok(Vec::new());
    }
    let child_prefix = format!("{old}/");
    let mut plan = vec![(folder.id.clone(), new.clone())];
    for f in folders {
        if let Some(rest) = f.name.strip_prefix(&child_prefix) {
            plan.push((f.id.clone(), format!("{new}/{rest}")));
        }
    }
    let moved: Vec<&str> = plan.iter().map(|(id, _)| id.as_str()).collect();
    for (_, name) in &plan {
        if folders
            .iter()
            .any(|f| !moved.contains(&f.id.as_str()) && f.name == *name)
        {
            return Err(MoveError::NameTaken(name.clone()));
        }
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::{
        can_reorder, folder_rows, folder_rows_ordered, move_folder, reorder_folder, MoveError,
    };
    use scout_vault_core::vault::Folder;

    fn f(id: &str, name: &str) -> Folder {
        Folder {
            id: id.into(),
            name: name.into(),
        }
    }

    #[test]
    fn folders_move_up_and_down_among_their_siblings() {
        let folders = vec![
            f("t", "Trabalho"),
            f("c", "Trabalho/Clientes"),
            f("i", "Trabalho/Interno"),
            f("p", "Pessoal"),
            f("b", "Bancos"),
        ];
        let ids = |order: &[String]| -> Vec<String> {
            folder_rows_ordered(&folders, order)
                .into_iter()
                .map(|r| r.id)
                .collect()
        };
        assert_eq!(ids(&[]), ["b", "p", "t", "c", "i"]);
        // "Trabalho" up, above "Pessoal": its subfolders go along.
        let order = reorder_folder(&folders, &[], "t", true).unwrap();
        assert_eq!(ids(&order), ["b", "t", "c", "i", "p"]);
        // A subfolder only moves among the subfolders of the same folder.
        let order = reorder_folder(&folders, &order, "i", true).unwrap();
        assert_eq!(ids(&order), ["b", "t", "i", "c", "p"]);
        assert_eq!(reorder_folder(&folders, &order, "i", true), None);
        assert_eq!(can_reorder(&folders, &order, "b"), (false, true));
        assert_eq!(can_reorder(&folders, &order, "p"), (true, false));
        // A new folder (not in the order yet) goes after the ordered ones.
        let mut more = folders.clone();
        more.push(f("a", "Amigos"));
        let rows: Vec<String> = folder_rows_ordered(&more, &order)
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(rows, ["b", "t", "i", "c", "p", "a"]);
    }

    #[test]
    fn rows_follow_the_tree() {
        let folders = vec![
            f("c", "Trabalho/Clientes"),
            f("p", "Pessoal"),
            f("t", "Trabalho"),
            f("x", "Sem/Mãe"),
            f("a", "Trabalho/Clientes/Acme"),
        ];
        let rows: Vec<_> = folder_rows(&folders)
            .into_iter()
            .map(|r| (r.id, r.label, r.depth))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("p".into(), "Pessoal".into(), 0),
                ("x".into(), "Sem/Mãe".into(), 0),
                ("t".into(), "Trabalho".into(), 0),
                ("c".into(), "Clientes".into(), 1),
                ("a".into(), "Acme".into(), 2),
            ]
        );
    }

    #[test]
    fn moving_a_folder_takes_its_subfolders() {
        let folders = vec![
            f("t", "Trabalho"),
            f("c", "Trabalho/Clientes"),
            f("a", "Trabalho/Clientes/Acme"),
            f("p", "Pessoal"),
        ];
        assert_eq!(
            move_folder(&folders, "c", Some("p")).unwrap(),
            vec![
                ("c".into(), "Pessoal/Clientes".into()),
                ("a".into(), "Pessoal/Clientes/Acme".into()),
            ]
        );
        // To the top level.
        assert_eq!(
            move_folder(&folders, "a", None).unwrap(),
            vec![("a".into(), "Acme".into())]
        );
        // Already there.
        assert!(move_folder(&folders, "c", Some("t")).unwrap().is_empty());
        assert!(move_folder(&folders, "p", None).unwrap().is_empty());
    }

    #[test]
    fn refuses_cycles_and_name_clashes() {
        let folders = vec![
            f("t", "Trabalho"),
            f("c", "Trabalho/Clientes"),
            f("p", "Pessoal"),
            f("pc", "Pessoal/Clientes"),
        ];
        assert_eq!(
            move_folder(&folders, "t", Some("c")),
            Err(MoveError::IntoItself)
        );
        assert_eq!(
            move_folder(&folders, "t", Some("t")),
            Err(MoveError::IntoItself)
        );
        assert_eq!(
            move_folder(&folders, "c", Some("p")),
            Err(MoveError::NameTaken("Pessoal/Clientes".into()))
        );
    }
}
