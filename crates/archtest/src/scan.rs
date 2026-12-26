use std::collections::BTreeMap;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, UseTree};

use crate::cfg;

#[derive(Debug)]
struct Scope {
    lines: (usize, usize),
    module: bool,
    bindings: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Default)]
pub(crate) struct FileScan {
    test_spans: Vec<(usize, usize)>,
    scopes: Vec<Scope>,
    open: Vec<usize>,
}

impl FileScan {
    pub(crate) fn parse(content: &str) -> Self {
        let mut scan = Self::default();
        if let Ok(file) = syn::parse_file(content) {
            if cfg::is_test(&file.attrs) {
                scan.test_spans.push((1, usize::MAX));
            } else {
                scan.scoped((1, usize::MAX), true, |scan| scan.visit_file(&file));
            }
        }
        scan
    }

    pub(crate) fn in_test(&self, line: usize) -> bool {
        self.test_spans.iter().any(|span| contains(*span, line))
    }

    pub(crate) fn binding(&self, name: &str, line: usize) -> Option<&[String]> {
        for scope in self.scopes.iter().rev() {
            if !contains(scope.lines, line) {
                continue;
            }
            if let Some(path) = scope.bindings.get(name) {
                return Some(path);
            }
            if scope.module {
                break;
            }
        }
        None
    }

    fn scoped(&mut self, lines: (usize, usize), module: bool, walk: impl FnOnce(&mut Self)) {
        self.open.push(self.scopes.len());
        self.scopes.push(Scope {
            lines,
            module,
            bindings: BTreeMap::new(),
        });
        walk(self);
        self.open.pop();
    }

    fn unless_test(
        &mut self,
        attributes: &[Attribute],
        node: &impl Spanned,
        walk: impl FnOnce(&mut Self),
    ) {
        if cfg::is_test(attributes) {
            self.test_spans.push(lines(node));
        } else {
            walk(self);
        }
    }

    fn bind(&mut self, tree: &UseTree, prefix: &mut Vec<String>) {
        match tree {
            UseTree::Path(path) => {
                prefix.push(path.ident.to_string());
                self.bind(&path.tree, prefix);
                prefix.pop();
            }
            UseTree::Name(name) if name.ident == "self" => {
                if let Some(last) = prefix.last() {
                    self.insert(last.clone(), prefix.clone());
                }
            }
            UseTree::Name(name) => self.alias(&name.ident, Some(&name.ident), prefix),
            UseTree::Rename(rename) => {
                let original = (rename.ident != "self").then_some(&rename.ident);
                self.alias(&rename.rename, original, prefix);
            }
            UseTree::Group(group) => {
                for item in &group.items {
                    self.bind(item, prefix);
                }
            }
            UseTree::Glob(_) => {}
        }
    }

    fn alias(&mut self, binding: &syn::Ident, original: Option<&syn::Ident>, prefix: &[String]) {
        let mut path = prefix.to_vec();
        path.extend(original.map(ToString::to_string));
        self.insert(binding.to_string(), path);
    }

    fn insert(&mut self, binding: String, path: Vec<String>) {
        if let Some(scope) = self.open.last().and_then(|&open| self.scopes.get_mut(open)) {
            scope.bindings.insert(binding, path);
        }
    }
}

fn lines(node: &impl Spanned) -> (usize, usize) {
    let span = node.span();
    (span.start().line, span.end().line)
}

fn contains((start, end): (usize, usize), line: usize) -> bool {
    (start..=end).contains(&line)
}

impl<'ast> Visit<'ast> for FileScan {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        self.unless_test(cfg::item(node), node, |scan| visit::visit_item(scan, node));
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        self.scoped(lines(node), true, |scan| visit::visit_item_mod(scan, node));
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        self.scoped(lines(node), false, |scan| visit::visit_block(scan, node));
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        self.bind(&node.tree, &mut Vec::new());
    }

    fn visit_impl_item(&mut self, node: &'ast syn::ImplItem) {
        self.unless_test(cfg::impl_item(node), node, |scan| {
            visit::visit_impl_item(scan, node);
        });
    }

    fn visit_trait_item(&mut self, node: &'ast syn::TraitItem) {
        self.unless_test(cfg::trait_item(node), node, |scan| {
            visit::visit_trait_item(scan, node);
        });
    }

    fn visit_foreign_item(&mut self, node: &'ast syn::ForeignItem) {
        self.unless_test(cfg::foreign_item(node), node, |scan| {
            visit::visit_foreign_item(scan, node);
        });
    }

    fn visit_stmt(&mut self, node: &'ast syn::Stmt) {
        self.unless_test(cfg::statement(node), node, |scan| {
            visit::visit_stmt(scan, node);
        });
    }

    fn visit_expr(&mut self, node: &'ast syn::Expr) {
        self.unless_test(cfg::expression(node), node, |scan| {
            visit::visit_expr(scan, node);
        });
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        self.unless_test(&node.attrs, node, |scan| visit::visit_arm(scan, node));
    }

    fn visit_field(&mut self, node: &'ast syn::Field) {
        self.unless_test(&node.attrs, node, |scan| visit::visit_field(scan, node));
    }

    fn visit_field_value(&mut self, node: &'ast syn::FieldValue) {
        self.unless_test(&node.attrs, node, |scan| {
            visit::visit_field_value(scan, node);
        });
    }

    fn visit_variant(&mut self, node: &'ast syn::Variant) {
        self.unless_test(&node.attrs, node, |scan| visit::visit_variant(scan, node));
    }
}
