//! Strictly escaped, zero-JavaScript, zero-external-CDN HTML5 renderer for the read-only
//! workspace-first Stream connect portal (`SPEC.md` §§5.8, 5.10, `WS-UX-1`, `WS-UX-3a`, `WS-UX-4a`).
//!
//! Feature: WS-UX-1, WS-COST-6, WS-UX-3a, WS-UX-4a
//!
//! Renders ONLY the workspaces authorized by the caller's verified groups, with:
//! - Unified dark-v3 collapsible left Nexus Sidebar rail (`<input type="checkbox">` + CSS,
//!   zero JavaScript) with Installation/Factory scope and a live Workspace Picker listing every
//!   authorized Stream and its launch surfaces,
//! - Native zero-JS HTML `popover="auto"` identity menu (`popovertarget="identity-menu"`) with
//!   light-dismiss on outside click and `Escape` and `box-sizing: border-box` containment,
//! - Workspace-first hero launch strip (`Open Desktop`, `Open Terminal`, `Open <service>`) with
//!   clean non-clickable `paused (sleeping)` / `suspended (budget)` badges when inactive,
//! - Crisp metadata chips (lifecycle, access/surface, `sandboxed`, `desktop: hybrid`,
//!   `codexMode: pod|tab`, `storage: ephemeral|persistent`, optional `cache: browser`, budget),
//! - Dynamic quickstart omitting `kubectl` prose for workspace/terminal/desktop/app-only callers,
//! - Zero-JS collapsible `<details class="kubectl-drawer">` shown strictly when
//!   `has_kubectl_access == true` (downloadable `kubelogin` kubeconfig `/kubeconfig/<stream>`,
//!   entry/API/OIDC/group metadata, copy-ready `kubectl` command, Identity group link, and
//!   declaration-repo `main` rights link).
//!
//! Lists zero members and joins nothing. Styled strictly with dark v3 design tokens, chip forms,
//! and button forms.

use std::collections::BTreeSet;

use workspace_model::budgets::BudgetState;
use workspace_model::declarations::{DesktopStorageMode, DesktopWorkVolumeMode};
use workspace_model::domain::{AccessMode, Lifecycle, RuntimeKind};
use workspace_model::quantities::{
    has_forbidden_connect_component_marker, is_connect_component_id,
};

use crate::budget::StreamBudgetCard;
use crate::connect::links::{
    AppLaunchLink, ConnectComponentLink, DesktopLaunchLink, RightsFileLink, TerminalLaunchLink,
    validate_connect_component_url, validate_safe_https_link,
};

/// View model for one authorized Stream row rendered on the connect page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamConnectCard {
    pub name: String,
    pub lifecycle: Lifecycle,
    pub access: AccessMode,
    pub runtime: Option<RuntimeKind>,
    pub has_kubectl_access: bool,
    pub uses_kernel: bool,
    pub entry_host: String,
    pub app_host: Option<String>,
    pub server_url: String,
    pub login_client_id: String,
    pub access_group: String,
    pub connect_command: String,
    pub kubeconfig_filename: String,
    pub kubeconfig_path: String,
    pub identity_group_url: Option<String>,
    pub rights_file_link: Option<RightsFileLink>,
    pub applications: Vec<AppLaunchLink>,
    pub terminal: Option<TerminalLaunchLink>,
    pub desktop: Option<DesktopLaunchLink>,
    pub budget: Option<StreamBudgetCard>,
}

/// Top-level page view model rendered into self-contained HTML5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectPageView {
    pub installation_name: String,
    pub factory_name: String,
    pub connect_hostname: String,
    pub identity_issuer: String,
    pub caller_display_name: String,
    pub caller_user: String,
    pub caller_groups: Vec<String>,
    pub account_console_url: Option<String>,
    pub sign_out_url: String,
    pub has_custom_identity_ca: bool,
    pub streams: Vec<StreamConnectCard>,
    pub components: Vec<ConnectComponentLink>,
}

/// Strict Content-Security-Policy blocking scripts, external assets, frames, forms, and base overrides.
pub const CONNECT_HTML_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Escapes all HTML special characters (`&`, `<`, `>`, `"`, `'`) for safe element and attribute
/// interpolation.
#[must_use]
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders the self-contained dark-v3 HTML5 Stream connect page.
#[must_use]
pub fn render_connect_page_html(view: &ConnectPageView) -> String {
    let inst = escape_html(&view.installation_name);
    let factory = escape_html(&view.factory_name);
    let host = escape_html(&view.connect_hostname);
    let issuer = escape_html(&view.identity_issuer);
    let caller = escape_html(&view.caller_display_name);
    let caller_user = escape_html(&view.caller_user);
    let caller_initial = view
        .caller_display_name
        .chars()
        .find(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or('U');
    let safe_account_url = view
        .account_console_url
        .as_deref()
        .and_then(validate_safe_https_link);
    let count = view.streams.len();
    let mut seen_component_ids: BTreeSet<&str> = BTreeSet::new();
    let safe_components: Vec<(&ConnectComponentLink, String)> = if view.caller_groups.is_empty() {
        Vec::new()
    } else {
        view.components
            .iter()
            .filter_map(|comp| {
                if comp.label.trim().is_empty()
                    || has_forbidden_connect_component_marker(&comp.id)
                    || has_forbidden_connect_component_marker(&comp.label)
                    || comp
                        .description
                        .as_deref()
                        .is_some_and(has_forbidden_connect_component_marker)
                    || comp
                        .category
                        .as_deref()
                        .is_some_and(has_forbidden_connect_component_marker)
                {
                    return None;
                }
                let safe_url = validate_connect_component_url(&comp.url)?;
                if !seen_component_ids.insert(comp.id.as_str()) {
                    return None;
                }
                Some((comp, safe_url))
            })
            .collect()
    };
    let comp_count = safe_components.len();
    let any_kubectl = view.streams.iter().any(|c| c.has_kubectl_access);
    let any_interactive = view
        .streams
        .iter()
        .any(|c| c.desktop.is_some() || c.terminal.is_some() || !c.applications.is_empty());

    let mut html = String::with_capacity(10240 + count * 2048 + comp_count * 512);
    html.push_str(
        "<!DOCTYPE html>\n<html lang=\"en\" data-theme=\"dark\">\n<head>\n<meta charset=\"utf-8\">\n",
    );
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    html.push_str("<title>");
    html.push_str(&inst);
    html.push_str(" &middot; Connect</title>\n<style>\n");
    html.push_str(CONNECT_PAGE_CSS);
    html.push_str("\n</style>\n</head>\n<body>\n");

    html.push_str("<a class=\"fx-skip\" href=\"#accessible-workspaces\">Skip to workspaces</a>\n");
    html.push_str("<div class=\"fx-shell\">\n");
    html.push_str("<input type=\"checkbox\" id=\"sidebar-toggle\" class=\"fx-side-check\" aria-label=\"Toggle navigation sidebar\">\n");
    html.push_str("<nav class=\"fx-side\" aria-label=\"Primary navigation\">\n");
    html.push_str("<div class=\"fx-side-head\">\n");
    html.push_str("<a class=\"fx-brand\" href=\"/\" title=\"Nexus Connect\">\n");
    html.push_str(NEXUS_LOGO_SVG);
    html.push_str("\n</a>\n");
    html.push_str("<label for=\"sidebar-toggle\" class=\"fx-side-toggle\" title=\"Collapse or expand sidebar\" aria-label=\"Collapse or expand sidebar\">\n");
    html.push_str("<svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"m15 18-6-6 6-6\"/></svg>\n");
    html.push_str("</label>\n");
    html.push_str("<label for=\"sidebar-toggle\" class=\"fx-btn fx-nav-toggle\" aria-label=\"Toggle navigation menu\">Navigation</label>\n</div>\n");

    html.push_str("<div class=\"fx-switch\" aria-label=\"Portal scope\">\n");
    html.push_str("<span class=\"fx-switch-head\"><b>");
    html.push_str(&inst);
    html.push_str("</b></span>\n");
    html.push_str("<span class=\"fx-ver\"><span>Factory</span><span class=\"fx-code\">");
    html.push_str(&factory);
    html.push_str("</span></span>\n");
    html.push_str("<span class=\"fx-ver\"><span>Surface</span><span class=\"fx-code\">Connect</span></span>\n");
    html.push_str("</div>\n");

    html.push_str("<div class=\"fx-nav-links\">\n");
    html.push_str("<div class=\"fx-nav-group\">\n<div class=\"fx-navh\">Overview</div>\n");
    html.push_str("<a class=\"fx-nav\" href=\"#accessible-workspaces\" aria-current=\"location\" title=\"Accessible Workspaces\">\n");
    html.push_str("<svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><rect x=\"3\" y=\"3\" width=\"7\" height=\"7\" rx=\"1\"/><rect x=\"14\" y=\"3\" width=\"7\" height=\"7\" rx=\"1\"/><rect x=\"3\" y=\"14\" width=\"7\" height=\"7\" rx=\"1\"/><rect x=\"14\" y=\"14\" width=\"7\" height=\"7\" rx=\"1\"/></svg>\n");
    html.push_str("<span>Accessible Workspaces</span>\n</a>\n</div>\n");

    html.push_str("<div class=\"fx-nav-group\" aria-label=\"Workspace Picker\">\n<div class=\"fx-navh\">Workspaces (");
    html.push_str(&count.to_string());
    html.push_str(")</div>\n");
    if view.streams.is_empty() {
        html.push_str("<div class=\"fx-nav-empty\">No workspaces assigned</div>\n");
    } else {
        for card in &view.streams {
            render_sidebar_stream_entry(&mut html, card);
        }
    }
    html.push_str("</div>\n");
    if !safe_components.is_empty() {
        html.push_str("<div class=\"fx-nav-group\" aria-label=\"Installation Components\">\n<div class=\"fx-navh\">Components (");
        html.push_str(&comp_count.to_string());
        html.push_str(")</div>\n");
        for (comp, safe_url) in &safe_components {
            render_sidebar_component_entry(&mut html, comp, safe_url);
        }
        html.push_str("</div>\n");
    }
    html.push_str("</div>\n");

    if let Some(ref account_url) = safe_account_url {
        html.push_str("<div class=\"fx-side-portal\">\n");
        html.push_str("<a class=\"fx-nav fx-portal-link\" href=\"");
        html.push_str(&escape_html(account_url));
        html.push_str(
            "\" target=\"_blank\" rel=\"noopener noreferrer\" title=\"Account &amp; Profile\">\n",
        );
        html.push_str("<svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"8\" r=\"4\"/><path d=\"M5 20a7 7 0 0 1 14 0\"/></svg>\n");
        html.push_str("<span>Account &amp; Profile</span>\n</a>\n</div>\n");
    }
    html.push_str("</nav>\n");

    html.push_str("<div class=\"fx-main\">\n");
    html.push_str("<header class=\"fx-top topbar\">\n<div class=\"topbar-inner\">\n<div class=\"topbar-title\">\n");
    html.push_str("<h1>");
    html.push_str(&inst);
    html.push_str(" <span class=\"muted-sep\">&middot;</span> Connect</h1>\n");
    html.push_str("<p class=\"subtitle\">Factory <code>");
    html.push_str(&factory);
    if any_kubectl {
        html.push_str("</code> &middot; Unified workspace portal &middot; 1-click SSO launch for authorized workspaces, plus short-lived per-Stream OIDC tokens (&le; 900 s, PKCE S256) for <code>kubectl</code>. Zero static tokens or private keys.</p>\n");
    } else {
        html.push_str("</code> &middot; Unified workspace portal &middot; 1-click SSO launch for your authorized workspaces. Zero static tokens or private keys.</p>\n");
    }
    html.push_str("</div>\n<div class=\"topbar-actions\">\n");
    html.push_str("<div class=\"profile-menu\">\n");
    html.push_str("<button type=\"button\" class=\"user-pill\" popovertarget=\"identity-menu\" aria-haspopup=\"dialog\" aria-controls=\"identity-menu\" aria-label=\"Profile and verified groups\">\n");
    html.push_str("<span class=\"fx-avatar\" aria-hidden=\"true\">");
    html.push(caller_initial);
    html.push_str("</span>\n<span class=\"user-pill-text\">\n");
    html.push_str("<span class=\"user-label\">Signed in</span>\n");
    html.push_str("<span class=\"user-name\">");
    html.push_str(&caller);
    html.push_str(" <span class=\"caret\" aria-hidden=\"true\">&#9662;</span></span>\n");
    html.push_str("</span>\n</button>\n");
    html.push_str("<div id=\"identity-menu\" class=\"profile-popover\" popover=\"auto\" role=\"dialog\" aria-label=\"Account and verified groups\">\n");
    html.push_str(
        "<div class=\"profile-section\">\n<div class=\"profile-kicker\">Verified identity</div>\n",
    );
    html.push_str("<div class=\"profile-display\">");
    html.push_str(&caller);
    html.push_str("</div>\n<div class=\"profile-sub\"><code class=\"fx-code\">");
    html.push_str(&caller_user);
    html.push_str("</code></div>\n</div>\n");
    html.push_str(
        "<div class=\"profile-section\">\n<div class=\"profile-kicker\">Verified groups (",
    );
    html.push_str(&view.caller_groups.len().to_string());
    html.push_str(")</div>\n");
    if view.caller_groups.is_empty() {
        html.push_str(
            "<div class=\"profile-empty\">No matching Stream groups for this factory.</div>\n",
        );
    } else {
        html.push_str("<ul class=\"profile-groups\">\n");
        for group in &view.caller_groups {
            html.push_str("<li><code class=\"fx-code\">");
            html.push_str(&escape_html(group));
            html.push_str("</code></li>\n");
        }
        html.push_str("</ul>\n");
    }
    html.push_str("</div>\n");
    if let Some(ref account_url) = safe_account_url {
        html.push_str(
            "<div class=\"profile-footer\">\n<a class=\"ar-beleg profile-account-link\" href=\"",
        );
        html.push_str(&escape_html(account_url));
        html.push_str("\" target=\"_blank\" rel=\"noopener noreferrer\">Account &amp; Profile &nearr;</a>\n</div>\n");
    }
    html.push_str("</div>\n</div>\n");
    let safe_sign_out = if view.sign_out_url.starts_with("/oauth2/sign_out")
        && !view
            .sign_out_url
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'"' | b'\'' | b'<' | b'>'))
    {
        view.sign_out_url.as_str()
    } else {
        "/oauth2/sign_out"
    };
    html.push_str("<a class=\"fx-btn signout-btn\" href=\"");
    html.push_str(&escape_html(safe_sign_out));
    html.push_str("\">Sign out</a>\n");
    html.push_str("</div>\n</div>\n</header>\n");

    html.push_str("<main class=\"fx-page wrap\" id=\"accessible-workspaces\">\n");
    html.push_str("<section class=\"mb-karte quickstart\" aria-label=\"How to connect\">\n");
    html.push_str("<div class=\"qs-title\">How to connect</div>\n");
    match (any_interactive, any_kubectl) {
        (true, true) => {
            html.push_str("<ol class=\"qs-steps\">\n");
            html.push_str("<li>Click a workspace launch button below to open your authorized desktop, terminal, or web app directly in a new tab via single sign-on.</li>\n");
            html.push_str("<li>For direct Kubernetes API access, expand <strong>Developer access</strong> on a workspace card to download its zero-secret kubeconfig and copy the <code>kubectl oidc-login</code> command (requires <code>kubectl</code> and <code>int128/kubelogin</code>).</li>\n");
            html.push_str("<li>Complete browser sign-in once per Stream client (<code>stream-&lt;name&gt;-login</code>); subsequent commands renew tokens automatically.</li>\n");
            html.push_str("</ol>\n");
        }
        (true, false) => {
            html.push_str("<ol class=\"qs-steps\">\n");
            html.push_str("<li>Click a workspace launch button below to open your authorized desktop, terminal, or web app directly in a new tab.</li>\n");
            html.push_str("<li>Each workspace reuses your identity single sign-on session behind its own isolated per-Stream login proxy &mdash; zero local CLI setup or static credentials required.</li>\n");
            html.push_str("</ol>\n");
        }
        (false, true) => {
            html.push_str("<ol class=\"qs-steps\">\n");
            html.push_str("<li>Expand <strong>Developer access</strong> on a workspace card below and download its zero-secret kubeconfig (contains only the public virtual cluster CA and <code>kubectl oidc-login</code> exec settings).</li>\n");
            html.push_str("<li>Click the connect command to select it and run it in your terminal (requires <code>kubectl</code> and <code>int128/kubelogin</code>).</li>\n");
            html.push_str("<li>Complete browser sign-in once per Stream client (<code>stream-&lt;name&gt;-login</code>); subsequent commands renew tokens automatically.</li>\n");
            html.push_str("</ol>\n");
        }
        (false, false) => {
            html.push_str("<p class=\"qs-empty\">Your signed-in identity currently has no active workspace assignments in this factory.</p>\n");
        }
    }
    html.push_str("<div class=\"qs-meta\">");
    html.push_str("<span><strong>Host:</strong> <code class=\"fx-code\">");
    html.push_str(&host);
    html.push_str("</code></span>");
    html.push_str("<span><strong>Issuer:</strong> <code class=\"fx-code\">");
    html.push_str(&issuer);
    html.push_str("</code></span>");
    if view.has_custom_identity_ca && any_kubectl {
        html.push_str("<span><strong>Private Issuer CA:</strong> embedded in kubeconfig</span>");
    }
    html.push_str("</div>\n</section>\n");

    html.push_str(
        "<div class=\"section-head\">\n<h2>Accessible Workspaces</h2>\n<span class=\"fx-chip fx-num\">",
    );
    html.push_str(&count.to_string());
    if count == 1 {
        html.push_str(" Workspace");
    } else {
        html.push_str(" Workspaces");
    }
    html.push_str("</span>\n</div>\n");

    if view.streams.is_empty() {
        html.push_str("<section class=\"empty-state\">\n");
        html.push_str("<h3>No accessible Workspaces</h3>\n");
        html.push_str("<p>Your signed-in groups do not currently grant access to any non-detached Stream in Factory <code class=\"fx-code\">");
        html.push_str(&factory);
        html.push_str("</code>. Ask a Stream lead or administrator to add you to the Stream's group in the identity service.</p>\n");
        html.push_str("</section>\n");
    } else {
        html.push_str("<div class=\"stream-grid\">\n");
        for card in &view.streams {
            render_stream_card(&mut html, card);
        }
        html.push_str("</div>\n");
    }

    if !safe_components.is_empty() {
        html.push_str("<section class=\"components-section\" id=\"installation-components\" aria-label=\"Installation Components\">\n");
        html.push_str("<div class=\"section-head\">\n<h2>Installation Components</h2>\n<span class=\"fx-chip fx-num\">");
        html.push_str(&comp_count.to_string());
        if comp_count == 1 {
            html.push_str(" Component");
        } else {
            html.push_str(" Components");
        }
        html.push_str("</span>\n</div>\n<div class=\"component-grid\">\n");
        for (comp, safe_url) in &safe_components {
            render_component_card(&mut html, comp, safe_url);
        }
        html.push_str("</div>\n</section>\n");
    }

    html.push_str("</main>\n");
    html.push_str("<footer class=\"wrap footer\">\n");
    html.push_str("Read-only connect endpoint &middot; Shows only workspaces granted by your verified groups &middot; Lists no members and serves no tokens or private keys.\n");
    html.push_str("</footer>\n</div>\n</div>\n</body>\n</html>\n");
    html
}

fn render_sidebar_stream_entry(html: &mut String, card: &StreamConnectCard) {
    let name = escape_html(&card.name);
    let initial = card
        .name
        .chars()
        .find(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or('W');
    let budget_suspended = card
        .budget
        .as_ref()
        .is_some_and(|b| b.state == BudgetState::Suspended);
    let sleeping = card.lifecycle == Lifecycle::Sleeping;
    let tone = if budget_suspended {
        "critical"
    } else if sleeping {
        "muted"
    } else if card.lifecycle == Lifecycle::Draining {
        "attention"
    } else {
        "accent"
    };

    html.push_str("<div class=\"fx-ws-entry\">\n");
    html.push_str("<a class=\"fx-nav fx-nav-ws\" href=\"#stream-");
    html.push_str(&name);
    html.push_str("\" title=\"");
    html.push_str(&name);
    html.push_str("\">\n<span class=\"fx-ws-badge\" data-tone=\"");
    html.push_str(tone);
    html.push_str("\" aria-hidden=\"true\">");
    html.push(initial);
    html.push_str("</span>\n<span class=\"fx-clip\">");
    html.push_str(&name);
    html.push_str("</span>\n<span class=\"fx-ws-dot\" data-tone=\"");
    html.push_str(tone);
    html.push_str("\" aria-hidden=\"true\"></span>\n</a>\n");

    let active_interactive = !sleeping
        && !budget_suspended
        && (card.desktop.is_some() || card.terminal.is_some() || !card.applications.is_empty());
    if active_interactive {
        html.push_str("<div class=\"fx-side-sub\">\n");
        if let Some(ref desk) = card.desktop
            && let Some(safe_url) = validate_safe_https_link(&desk.url)
        {
            html.push_str("<a class=\"fx-subnav\" href=\"");
            html.push_str(&escape_html(&safe_url));
            html.push_str("\" target=\"_blank\" rel=\"noopener noreferrer\"><span>Desktop</span><span class=\"fx-ext\" aria-hidden=\"true\">&nearr;</span></a>\n");
        }
        if let Some(ref term) = card.terminal
            && let Some(safe_url) = validate_safe_https_link(&term.url)
        {
            html.push_str("<a class=\"fx-subnav\" href=\"");
            html.push_str(&escape_html(&safe_url));
            html.push_str("\" target=\"_blank\" rel=\"noopener noreferrer\"><span>Terminal</span><span class=\"fx-ext\" aria-hidden=\"true\">&nearr;</span></a>\n");
        }
        for app in &card.applications {
            if let Some(safe_url) = validate_safe_https_link(&app.url) {
                html.push_str("<a class=\"fx-subnav\" href=\"");
                html.push_str(&escape_html(&safe_url));
                html.push_str(
                    "\" target=\"_blank\" rel=\"noopener noreferrer\"><span class=\"fx-clip\">",
                );
                html.push_str(&escape_html(&app.service));
                html.push_str(
                    "</span><span class=\"fx-ext\" aria-hidden=\"true\">&nearr;</span></a>\n",
                );
            }
        }
        html.push_str("</div>\n");
    }
    html.push_str("</div>\n");
}

fn render_sidebar_component_entry(html: &mut String, comp: &ConnectComponentLink, safe_url: &str) {
    let label = escape_html(&comp.label);
    let initial = comp
        .label
        .chars()
        .chain(comp.id.chars())
        .find(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or('C');
    html.push_str("<a class=\"fx-nav fx-nav-comp\" href=\"");
    html.push_str(&escape_html(safe_url));
    html.push_str("\" target=\"_blank\" rel=\"noopener noreferrer\" title=\"");
    html.push_str(&label);
    html.push_str("\">\n<span class=\"fx-ws-badge fx-comp-badge\" aria-hidden=\"true\">");
    html.push(initial);
    html.push_str("</span>\n<span class=\"fx-clip\">");
    html.push_str(&label);
    html.push_str("</span>\n<span class=\"fx-ext\" aria-hidden=\"true\">&nearr;</span>\n</a>\n");
}

fn render_component_card(html: &mut String, comp: &ConnectComponentLink, safe_url: &str) {
    let id = escape_html(&comp.id);
    let label = escape_html(&comp.label);
    let display_url = escape_html(safe_url.strip_prefix("https://").unwrap_or(safe_url));

    html.push_str("<article class=\"mb-karte component-card\"");
    if is_connect_component_id(&comp.id) {
        html.push_str(" id=\"component-");
        html.push_str(&id);
        html.push('"');
    }
    html.push_str(" data-component=\"");
    html.push_str(&id);
    html.push_str(
        "\">\n<div class=\"component-card-head\">\n<div class=\"component-title-row\">\n",
    );
    html.push_str("<h3 class=\"component-name\">");
    html.push_str(&label);
    html.push_str("</h3>\n");
    if let Some(ref category) = comp.category
        && !category.trim().is_empty()
    {
        html.push_str("<span class=\"fx-chip\">");
        html.push_str(&escape_html(category));
        html.push_str("</span>\n");
    }
    html.push_str("</div>\n<a class=\"fx-btn component-launch\" href=\"");
    html.push_str(&escape_html(safe_url));
    html.push_str("\" target=\"_blank\" rel=\"noopener noreferrer\" aria-label=\"Open ");
    html.push_str(&label);
    html.push_str("\">Open &nearr;</a>\n</div>\n");
    if let Some(ref desc) = comp.description
        && !desc.trim().is_empty()
    {
        html.push_str("<p class=\"component-desc\">");
        html.push_str(&escape_html(desc));
        html.push_str("</p>\n");
    }
    html.push_str("<div class=\"component-meta\"><code class=\"fx-code\">");
    html.push_str(&display_url);
    html.push_str("</code></div>\n</article>\n");
}

const NEXUS_LOGO_SVG: &str = r#"<svg viewBox="0 0 422 100" preserveAspectRatio="xMinYMid slice" role="img" aria-label="Nexus"><g><rect x="0" y="0" width="20" height="14" rx="2" fill="var(--fx-brand-ink)"/><rect x="24" y="0" width="24" height="14" rx="2" fill="var(--fx-brand-red)"/><rect x="80" y="0" width="20" height="14" rx="2" fill="var(--fx-brand-ink)"/></g><g><rect x="0" y="21.5" width="20" height="14" rx="2" fill="var(--fx-brand-ink)"/><rect x="31" y="21.5" width="24" height="14" rx="2" fill="var(--fx-brand-red)"/><rect x="80" y="21.5" width="20" height="14" rx="2" fill="var(--fx-brand-ink)"/></g><g><rect x="0" y="43" width="20" height="14" rx="2" fill="var(--fx-brand-ink)"/><rect x="38" y="43" width="24" height="14" rx="2" fill="var(--fx-brand-red)"/><rect x="80" y="43" width="20" height="14" rx="2" fill="var(--fx-brand-ink)"/></g><g><rect x="0" y="64.5" width="20" height="14" rx="2" fill="var(--fx-brand-ink)"/><rect x="45" y="64.5" width="24" height="14" rx="2" fill="var(--fx-brand-red)"/><rect x="80" y="64.5" width="20" height="14" rx="2" fill="var(--fx-brand-ink)"/></g><g><rect x="0" y="86" width="20" height="14" rx="2" fill="var(--fx-brand-ink)"/><rect x="52" y="86" width="24" height="14" rx="2" fill="var(--fx-brand-red)"/><rect x="80" y="86" width="20" height="14" rx="2" fill="var(--fx-brand-ink)"/></g><g transform="translate(138.25 23.38) scale(0.619)"><clipPath id="nx-logo-clip"><rect x="-20" y="-7" width="104" height="100"/></clipPath><path fill="none" stroke="var(--fx-brand-ink)" stroke-width="14" stroke-linejoin="round" d="M0,93V-7M0,32A32,32 0 0 1 64,32V93"/><path fill="none" stroke="var(--fx-brand-ink)" stroke-width="14" stroke-linejoin="round" transform="translate(94 0)" d="M0,43H93M86,43A43,43 0 1 0 76,70.6"/><g transform="translate(207 0)" clip-path="url(#nx-logo-clip)"><path fill="none" stroke="var(--fx-brand-ink)" stroke-width="14" stroke-linejoin="round" d="M-6.4,-17L70.4,103M70.4,-17L-6.4,103"/></g><path fill="none" stroke="var(--fx-brand-ink)" stroke-width="14" stroke-linejoin="round" transform="translate(300 0)" d="M0,-7V54A32,32 0 0 0 64,54M64,-7V93"/><path fill="none" stroke="var(--fx-brand-ink)" stroke-width="14" stroke-linejoin="round" transform="translate(396 0)" d="M51.5,12.4A27,21.5 0 1 0 27,43A27,21.5 0 1 1 2.5,73.6"/></g></svg>"#;

fn render_stream_card(html: &mut String, card: &StreamConnectCard) {
    let name = escape_html(&card.name);
    let entry_host = escape_html(&card.entry_host);
    let server_url = escape_html(&card.server_url);
    let client_id = escape_html(&card.login_client_id);
    let group = escape_html(&card.access_group);
    let cmd = escape_html(&card.connect_command);
    let filename = escape_html(&card.kubeconfig_filename);
    let state_tone = match card.lifecycle {
        Lifecycle::Active => Some("accent"),
        Lifecycle::Draining => Some("attention"),
        Lifecycle::Sleeping | Lifecycle::Detached => None,
    };
    let state_text = card.lifecycle.as_str();
    let access_text = card.access.as_str();
    let access_desc = match card.access {
        AccessMode::Admin => "cluster-admin inside virtual cluster",
        AccessMode::Gitops => "read-only view inside virtual cluster (changes via Git)",
    };
    let budget_suspended = card
        .budget
        .as_ref()
        .is_some_and(|b| b.state == BudgetState::Suspended);
    let sleeping = card.lifecycle == Lifecycle::Sleeping;

    html.push_str("<article class=\"mb-karte stream-card\" id=\"stream-");
    html.push_str(&name);
    html.push_str("\" data-stream=\"");
    html.push_str(&name);
    html.push_str("\">\n<div class=\"card-head\">\n<div class=\"stream-title-row\">\n");
    html.push_str("<h3 class=\"stream-name\">");
    html.push_str(&name);
    html.push_str("</h3>\n");
    if let Some(tone) = state_tone {
        html.push_str("<span class=\"fx-chip\" data-tone=\"");
        html.push_str(tone);
        html.push_str("\">");
    } else {
        html.push_str("<span class=\"fx-chip\">");
    }
    html.push_str(state_text);
    html.push_str("</span>\n");
    if card.has_kubectl_access {
        html.push_str("<span class=\"fx-chip\" title=\"");
        html.push_str(access_desc);
        html.push_str("\">");
        html.push_str(access_text);
        html.push_str("</span>\n");
    } else if !card.applications.is_empty() && card.terminal.is_some() {
        html.push_str("<span class=\"fx-chip\">apps &amp; terminal</span>\n");
    } else if card.terminal.is_some() {
        html.push_str("<span class=\"fx-chip\">terminal</span>\n");
    } else {
        html.push_str("<span class=\"fx-chip\">apps</span>\n");
    }
    if card.runtime == Some(RuntimeKind::Sandboxed) {
        html.push_str("<span class=\"fx-chip\">sandboxed</span>\n");
    }
    if card.uses_kernel {
        html.push_str("<span class=\"fx-chip\">kernel</span>\n");
    } else {
        html.push_str("<span class=\"fx-chip\">standalone</span>\n");
    }
    if let Some(ref desk) = card.desktop {
        html.push_str("<span class=\"fx-chip\" data-tone=\"accent\">desktop: hybrid</span>\n");
        html.push_str("<span class=\"fx-chip\">codexMode: ");
        html.push_str(desk.codex_mode.as_str());
        html.push_str("</span>\n");
        match desk.work_volume_mode {
            DesktopWorkVolumeMode::Ephemeral => {
                html.push_str("<span class=\"fx-chip\">storage: ephemeral</span>\n");
            }
            DesktopWorkVolumeMode::PersistentPerUser => {
                html.push_str("<span class=\"fx-chip\">storage: persistent");
                if let Some(ref size) = desk.work_volume_size {
                    html.push_str(" (");
                    html.push_str(&escape_html(size));
                    html.push(')');
                }
                html.push_str("</span>\n");
            }
        }
        if desk.storage_mode == DesktopStorageMode::BrowserCache {
            html.push_str("<span class=\"fx-chip\">cache: browser</span>\n");
        }
    }
    if let Some(ref b) = card.budget {
        match b.state {
            BudgetState::Ok => {
                html.push_str("<span class=\"fx-chip\" data-tone=\"accent\">budget: ok</span>\n");
            }
            BudgetState::Stale => {
                html.push_str(
                    "<span class=\"fx-chip\" data-tone=\"attention\">budget: stale</span>\n",
                );
            }
            BudgetState::Warning => {
                html.push_str(
                    "<span class=\"fx-chip\" data-tone=\"attention\">budget: warning</span>\n",
                );
            }
            BudgetState::ModelBlocked => {
                html.push_str(
                    "<span class=\"fx-chip\" data-tone=\"attention\">budget: models paused</span>\n",
                );
            }
            BudgetState::Suspended => {
                html.push_str(
                    "<span class=\"fx-chip\" data-tone=\"critical\">budget: suspended</span>\n",
                );
            }
        }
    }
    html.push_str("</div>\n</div>\n");

    if card.lifecycle == Lifecycle::Sleeping {
        html.push_str("<div class=\"notice notice-sleep\">This Stream is currently <strong>sleeping</strong> (virtual control plane scaled to 0). Waking happens only through a declaration pull request.</div>\n");
    } else if card.lifecycle == Lifecycle::Draining {
        html.push_str("<div class=\"notice notice-drain\">This Stream is currently <strong>draining</strong>; existing work is finishing before sleep or detach.</div>\n");
    }
    if let Some(ref b) = card.budget {
        let month_str = escape_html(&b.month);
        let amounts = match (b.currency, b.spent_cents, b.monthly_budget_cents) {
            (Some(cur), Some(spent), Some(cap)) => Some((
                escape_html(&cur.format_cents(spent)),
                escape_html(&cur.format_cents(cap)),
            )),
            _ => None,
        };
        if b.state == BudgetState::Suspended {
            html.push_str("<div class=\"notice notice-budget-suspend\">This Stream is currently <strong>budget-suspended</strong> for <code class=\"fx-code\">");
            html.push_str(&month_str);
            if let Some((ref spent_str, ref budget_str)) = amounts {
                html.push_str("</code> (spent ");
                html.push_str(spent_str);
                html.push_str(" of ");
                html.push_str(budget_str);
                html.push_str("). Workload pods and model calls are paused until the monthly budget is raised via a four-eyes-approved pull request or the UTC calendar month resets.</div>\n");
            } else {
                html.push_str("</code> (budget figures unavailable). Workload pods and model calls are paused until suspension is lifted.</div>\n");
            }
        } else if b.state == BudgetState::ModelBlocked {
            html.push_str("<div class=\"notice notice-budget-warn\"><strong>Model calls paused</strong> for <code class=\"fx-code\">");
            html.push_str(&month_str);
            if let Some((ref spent_str, ref budget_str)) = amounts {
                html.push_str(
                    "</code>: unpriced or refused model calls were reported for this epic (spent ",
                );
                html.push_str(spent_str);
                html.push_str(" of ");
                html.push_str(budget_str);
                html.push_str("). Non-model workload pods remain running while gateway model routes fail closed.</div>\n");
            } else {
                html.push_str("</code>: unpriced or refused model calls were reported for this epic. Non-model workload pods remain running while gateway model routes fail closed.</div>\n");
            }
        } else if b.state == BudgetState::Stale {
            html.push_str("<div class=\"notice notice-budget-warn\"><strong>Budget data stale</strong> for <code class=\"fx-code\">");
            html.push_str(&month_str);
            html.push_str("</code>: the spend snapshot is missing or older than the freshness window. Existing limits are held fail-closed until a fresh statement arrives.</div>\n");
        } else if b.state == BudgetState::Warning {
            html.push_str("<div class=\"notice notice-budget-warn\"><strong>Budget warning</strong> for <code class=\"fx-code\">");
            html.push_str(&month_str);
            if let Some((ref spent_str, ref budget_str)) = amounts {
                html.push_str("</code>: month-to-date spend ");
                html.push_str(spent_str);
                html.push_str(" of ");
                html.push_str(budget_str);
                html.push_str(" has reached the warning threshold.</div>\n");
            } else {
                html.push_str(
                    "</code>: month-to-date spend has reached the warning threshold.</div>\n",
                );
            }
        }
    }

    let has_hero =
        card.desktop.is_some() || card.terminal.is_some() || !card.applications.is_empty();
    if has_hero {
        html.push_str(
            "<div class=\"hero-actions\" aria-label=\"Workspace launch actions\">\n<div class=\"hero-list\">\n",
        );
        if let Some(ref desk) = card.desktop {
            let path = escape_html(&desk.path);
            if sleeping {
                html.push_str(
                    "<span class=\"app-pill-paused\"><span>Desktop</span> <code class=\"fx-code\">",
                );
                html.push_str(&path);
                html.push_str("</code> <span class=\"fx-chip\">paused (sleeping)</span></span>\n");
            } else if budget_suspended {
                html.push_str(
                    "<span class=\"app-pill-paused\"><span>Desktop</span> <code class=\"fx-code\">",
                );
                html.push_str(&path);
                html.push_str("</code> <span class=\"fx-chip\" data-tone=\"critical\">suspended (budget)</span></span>\n");
            } else if let Some(safe_url) = validate_safe_https_link(&desk.url) {
                html.push_str(
                    "<a class=\"fx-btn app-launch desktop-launch\" data-variant=\"primary\" href=\"",
                );
                html.push_str(&escape_html(&safe_url));
                html.push_str("\" target=\"_blank\" rel=\"noopener noreferrer\">Open Desktop <code class=\"fx-code\">");
                html.push_str(&path);
                html.push_str("</code> &nearr;</a>\n");
            }
        }
        if let Some(ref term) = card.terminal {
            let path = escape_html(&term.path);
            if sleeping {
                html.push_str("<span class=\"app-pill-paused\"><span>Terminal</span> <code class=\"fx-code\">");
                html.push_str(&path);
                html.push_str("</code> <span class=\"fx-chip\">paused (sleeping)</span></span>\n");
            } else if budget_suspended {
                html.push_str("<span class=\"app-pill-paused\"><span>Terminal</span> <code class=\"fx-code\">");
                html.push_str(&path);
                html.push_str("</code> <span class=\"fx-chip\" data-tone=\"critical\">suspended (budget)</span></span>\n");
            } else if let Some(safe_url) = validate_safe_https_link(&term.url) {
                if card.desktop.is_none() {
                    html.push_str("<a class=\"fx-btn app-launch terminal-launch\" data-variant=\"primary\" href=\"");
                } else {
                    html.push_str("<a class=\"fx-btn app-launch terminal-launch\" href=\"");
                }
                html.push_str(&escape_html(&safe_url));
                html.push_str("\" target=\"_blank\" rel=\"noopener noreferrer\">Open Terminal <code class=\"fx-code\">");
                html.push_str(&path);
                html.push_str("</code> &nearr;</a>\n");
            }
        }
        let apps_are_primary = card.desktop.is_none() && card.terminal.is_none();
        for app in &card.applications {
            let svc = escape_html(&app.service);
            let path = escape_html(&app.path);
            if sleeping {
                html.push_str("<span class=\"app-pill-paused\"><span>");
                html.push_str(&svc);
                html.push_str("</span> <code class=\"fx-code\">");
                html.push_str(&path);
                html.push_str("</code> <span class=\"fx-chip\">paused (sleeping)</span></span>\n");
            } else if budget_suspended {
                html.push_str("<span class=\"app-pill-paused\"><span>");
                html.push_str(&svc);
                html.push_str("</span> <code class=\"fx-code\">");
                html.push_str(&path);
                html.push_str(
                    "</code> <span class=\"fx-chip\" data-tone=\"critical\">suspended (budget)</span></span>\n",
                );
            } else if let Some(safe_url) = validate_safe_https_link(&app.url) {
                if apps_are_primary {
                    html.push_str(
                        "<a class=\"fx-btn app-launch\" data-variant=\"primary\" href=\"",
                    );
                } else {
                    html.push_str("<a class=\"fx-btn app-launch\" href=\"");
                }
                html.push_str(&escape_html(&safe_url));
                html.push_str("\" target=\"_blank\" rel=\"noopener noreferrer\">Open ");
                html.push_str(&svc);
                html.push_str(" <code class=\"fx-code\">");
                html.push_str(&path);
                html.push_str("</code> &nearr;</a>\n");
            }
        }
        html.push_str("</div>\n</div>\n");
    }

    if card.app_host.is_some() || card.budget.is_some() {
        html.push_str("<dl class=\"meta-grid\">\n");
        if let Some(ref app_host) = card.app_host {
            html.push_str("<div><dt>Workspace host</dt><dd><code class=\"fx-code\">");
            html.push_str(&escape_html(app_host));
            html.push_str("</code></dd></div>\n");
        }
        if let Some(ref b) = card.budget {
            let month_str = escape_html(&b.month);
            if b.board_item > 0 {
                html.push_str("<div><dt>Epic</dt><dd><code class=\"fx-code\">#");
                html.push_str(&b.board_item.to_string());
                html.push_str("</code></dd></div>\n");
            }
            if !b.allocation_key.is_empty() {
                let alloc = escape_html(&b.allocation_key);
                html.push_str("<div><dt>Allocation key</dt><dd><code class=\"fx-code\">");
                html.push_str(&alloc);
                html.push_str("</code></dd></div>\n");
            }
            html.push_str("<div><dt>Monthly budget (");
            html.push_str(&month_str);
            html.push_str(")</dt><dd class=\"fx-num\">");
            if let (Some(cur), Some(spent), Some(cap)) =
                (b.currency, b.spent_cents, b.monthly_budget_cents)
            {
                let spent_str = escape_html(&cur.format_cents(spent));
                let budget_str = escape_html(&cur.format_cents(cap));
                let prov = if b.provisional { " (provisional)" } else { "" };
                html.push_str("<code class=\"fx-code\">");
                html.push_str(&spent_str);
                html.push_str(" / ");
                html.push_str(&budget_str);
                html.push_str("</code>");
                html.push_str(prov);
            } else {
                html.push_str("Unavailable");
            }
            html.push_str(" &middot; ");
            html.push_str(b.state.as_str());
            html.push_str("</dd></div>\n");
        }
        html.push_str("</dl>\n");
    }

    if card.has_kubectl_access {
        html.push_str("<details class=\"kubectl-drawer\">\n");
        html.push_str("<summary class=\"kubectl-drawer-summary\"><span>Developer access (<code class=\"fx-code\">kubectl</code> &amp; governance)</span><span class=\"kubectl-drawer-hint\">kubeconfig, CLI, group &amp; rights &#9662;</span></summary>\n");
        html.push_str("<div class=\"kubectl-drawer-body\">\n");
        if is_safe_relative_kubeconfig_path(&card.kubeconfig_path) {
            html.push_str("<div class=\"kubectl-drawer-actions\">\n<a class=\"fx-btn\" data-variant=\"primary\" href=\"");
            html.push_str(&escape_html(&card.kubeconfig_path));
            html.push_str("\" download=\"");
            html.push_str(&filename);
            html.push_str("\">Download kubeconfig</a>\n</div>\n");
        }
        html.push_str("<dl class=\"meta-grid\">\n");
        html.push_str("<div><dt>Entry host</dt><dd><code class=\"fx-code\">");
        html.push_str(&entry_host);
        html.push_str("</code></dd></div>\n");
        html.push_str("<div><dt>API endpoint</dt><dd><code class=\"fx-code\">");
        html.push_str(&server_url);
        html.push_str("</code></dd></div>\n");
        html.push_str("<div><dt>OIDC client</dt><dd><code class=\"fx-code\">");
        html.push_str(&client_id);
        html.push_str("</code></dd></div>\n");
        html.push_str("<div><dt>Access group</dt><dd><code class=\"fx-code\">");
        html.push_str(&group);
        html.push_str("</code></dd></div>\n");
        html.push_str("</dl>\n");

        html.push_str("<div class=\"cmd-block\">\n<div class=\"cmd-label\">Copy-ready connect command <span class=\"cmd-hint\">(click command to select)</span></div>\n");
        html.push_str("<pre class=\"cmd\"><code class=\"fx-code\">");
        html.push_str(&cmd);
        html.push_str("</code></pre>\n</div>\n");

        html.push_str("<div class=\"links-row\" aria-label=\"Permissions and rights links\">\n");
        if let Some(ref id_url) = card.identity_group_url
            && let Some(safe_url) = validate_safe_https_link(id_url)
        {
            html.push_str("<a class=\"ar-beleg\" href=\"");
            html.push_str(&escape_html(&safe_url));
            html.push_str("\" target=\"_blank\" rel=\"noopener noreferrer\">");
            html.push_str("<span class=\"link-tag\">Identity group</span>");
            html.push_str("<span>Open group in identity service (<code class=\"fx-code\">");
            html.push_str(&group);
            html.push_str("</code>) &nearr;</span></a>\n");
        }
        if let Some(ref rf) = card.rights_file_link
            && let Some(safe_url) = validate_safe_https_link(&rf.url)
        {
            html.push_str("<a class=\"ar-beleg\" href=\"");
            html.push_str(&escape_html(&safe_url));
            html.push_str("\" target=\"_blank\" rel=\"noopener noreferrer\">");
            html.push_str("<span class=\"link-tag\">Rights file</span>");
            html.push_str("<span>View <code class=\"fx-code\">");
            html.push_str(&escape_html(&rf.repo_path));
            html.push_str("</code> at <code class=\"fx-code\">main</code> &nearr;</span></a>\n");
        }
        html.push_str("</div>\n</div>\n</details>\n");
    }
    html.push_str("</article>\n");
}

fn is_safe_relative_kubeconfig_path(path: &str) -> bool {
    let Some(stream_part) = path.strip_prefix("/kubeconfig/") else {
        return false;
    };
    !stream_part.is_empty()
        && stream_part
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

const CONNECT_PAGE_CSS: &str = r#"/* Dark v3 workspace portal design tokens, collapsible left rail, popover, chips, and buttons (zero motion, zero external assets). */
:root {
  --db-adaptive-bg-basic-level-1-default: #121212;
  --db-adaptive-bg-basic-level-2-default: #181818;
  --db-adaptive-bg-basic-level-3-default: #202020;
  --db-adaptive-bg-basic-transparent-hovered: rgba(255, 255, 255, .04);
  --db-adaptive-on-bg-basic-emphasis-100-default: #FAFAFA;
  --db-adaptive-on-bg-basic-emphasis-90-default: #E4E4E4;
  --db-adaptive-on-bg-basic-emphasis-80-default: #BDBDBD;
  --db-adaptive-on-bg-basic-emphasis-70-default: #9E9E9E;
  --db-adaptive-on-bg-basic-emphasis-60-default: #5C5C5C;
  --db-adaptive-on-bg-basic-emphasis-50-default: #2A2A2A;
  --db-adaptive-on-bg-basic-emphasis-40-default: #222222;
  --fx-accent: #3FA9A1;
  --fx-accent-soft: rgba(63, 169, 161, .14);
  --fx-on-accent: #06110F;
  --fx-link: #9CDCD6;
  --fx-attention: #FF8A3D;
  --fx-attention-soft: rgba(255, 138, 61, .13);
  --fx-critical: #F25563;
  --fx-critical-soft: rgba(242, 85, 99, .13);
  --fx-brand-ink: #FFFFFF;
  --fx-brand-red: #EC0016;
  --fx-font: "Inter", ui-sans-serif, system-ui, sans-serif;
  --fx-mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --fx-radius: 10px;
  --fx-radius-sm: 8px;
  color-scheme: dark;
  box-sizing: border-box;
}
*, *::before, *::after { box-sizing: border-box; }
html, body { min-height: 100%; }
body {
  margin: 0;
  background: var(--db-adaptive-bg-basic-level-1-default);
  color: var(--db-adaptive-on-bg-basic-emphasis-100-default);
  font-family: var(--fx-font);
  font-size: 16px;
  line-height: 1.5;
  font-optical-sizing: auto;
  letter-spacing: -.005em;
  -webkit-font-smoothing: antialiased;
  font-feature-settings: "cv11";
}
a { color: var(--fx-link); text-underline-offset: 3px; }
button, input { font: inherit; color: inherit; }
code, pre, .fx-code { font-family: var(--fx-mono); font-size: 13.5px; }
:focus-visible { outline: 2px solid var(--fx-accent); outline-offset: 2px; border-radius: 6px; }
.fx-num { font-variant-numeric: tabular-nums; }
.fx-clip { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; min-width: 0; }
.fx-skip {
  position: absolute;
  inset: 8px auto auto 8px;
  z-index: 50;
  padding: 10px 16px;
  background: var(--db-adaptive-bg-basic-level-1-default);
  border: 1px solid var(--fx-accent);
  border-radius: var(--fx-radius-sm);
  color: var(--fx-link);
  text-decoration: none;
  transform: translateY(-200%);
}
.fx-skip:focus { transform: none; }

/* ---------- Unified Nexus Management Plane v3 Collapsible Left Sidebar (zero-JS CSS) ---------- */
.fx-shell {
  display: grid;
  grid-template-columns: 260px minmax(0, 1fr);
  min-height: 100vh;
  background: var(--db-adaptive-bg-basic-level-1-default);
}
.fx-side-check {
  position: absolute;
  opacity: 0;
  width: 1px;
  height: 1px;
  margin: 0;
  pointer-events: none;
}
.fx-side {
  position: sticky;
  top: 0;
  height: 100vh;
  overflow-y: auto;
  border-right: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
  background: var(--db-adaptive-bg-basic-level-1-default);
  padding: 16px 12px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.fx-side-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.fx-brand {
  display: flex;
  align-items: center;
  padding: 4px 8px;
  text-decoration: none;
}
.fx-brand svg {
  height: 26px;
  aspect-ratio: 422 / 100;
  display: block;
}
.fx-side-toggle {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 36px;
  height: 36px;
  flex: none;
  border: 0;
  border-radius: var(--fx-radius-sm);
  background: none;
  color: var(--db-adaptive-on-bg-basic-emphasis-80-default);
  cursor: pointer;
}
.fx-side-toggle:hover { background: var(--db-adaptive-bg-basic-transparent-hovered); }
.fx-btn.fx-nav-toggle {
  display: none;
  flex: none;
  height: 36px;
  padding: 0 12px;
  font-size: 14px;
  white-space: nowrap;
}
.fx-side-check:focus-visible ~ .fx-side :is(.fx-side-toggle, .fx-nav-toggle) {
  outline: 2px solid var(--fx-accent);
  outline-offset: 2px;
}
@media (min-width: 901px) {
  .fx-shell:has(> #sidebar-toggle:checked) {
    grid-template-columns: 70px minmax(0, 1fr);
  }
  #sidebar-toggle:checked ~ .fx-side .fx-side-head { flex-direction: column; }
  #sidebar-toggle:checked ~ .fx-side .fx-brand { padding: 4px 0; }
  #sidebar-toggle:checked ~ .fx-side .fx-brand svg { aspect-ratio: 1; }
  #sidebar-toggle:checked ~ .fx-side .fx-side-toggle svg { transform: rotate(180deg); }
  #sidebar-toggle:checked ~ .fx-side :is(.fx-nav > span:not(.fx-ws-badge), .fx-navh, .fx-nav-empty, .fx-switch, .fx-side-sub) {
    display: none;
  }
  #sidebar-toggle:checked ~ .fx-side .fx-nav {
    width: 46px;
    height: 46px;
    padding: 0;
    justify-content: center;
  }
  #sidebar-toggle:checked ~ .fx-side a.fx-nav.fx-nav-comp > span.fx-ext {
    display: inline;
    position: absolute;
    top: 4px;
    right: 5px;
    margin: 0;
    font-size: 10px;
    line-height: 1;
    color: var(--fx-link);
  }
  #sidebar-toggle:checked ~ .fx-side .fx-nav-links > .fx-nav-group + .fx-nav-group {
    border-top: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
    padding-top: 10px;
  }
}
.fx-switch {
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
  border-radius: var(--fx-radius-sm);
  background: var(--db-adaptive-bg-basic-level-2-default);
  padding: 8px 0;
}
.fx-switch-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  height: 28px;
  margin: 0 6px;
  padding: 0 6px;
  border-radius: 6px;
}
.fx-switch b {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 15px;
  font-weight: 600;
  line-height: 20px;
  display: block;
}
.fx-ver {
  display: grid;
  grid-template-columns: 60px minmax(0, 1fr);
  column-gap: 8px;
  padding: 0 12px;
  font-size: 13px;
  line-height: 22px;
  white-space: nowrap;
  color: var(--db-adaptive-on-bg-basic-emphasis-90-default);
}
.fx-ver > span:first-child { color: var(--db-adaptive-on-bg-basic-emphasis-70-default); }
.fx-ver > span:last-child { overflow: hidden; text-overflow: ellipsis; }
.fx-nav-links {
  display: flex;
  flex-direction: column;
  gap: 14px;
  flex: 1 1 auto;
}
.fx-nav-group {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.fx-navh {
  padding: 6px 12px 2px;
  font-size: 12.5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: .04em;
  color: var(--db-adaptive-on-bg-basic-emphasis-70-default);
}
.fx-nav-empty {
  padding: 6px 12px;
  font-size: 13px;
  color: var(--db-adaptive-on-bg-basic-emphasis-70-default);
}
.fx-nav {
  display: flex;
  align-items: center;
  gap: 10px;
  height: 40px;
  padding: 0 12px;
  border-radius: var(--fx-radius-sm);
  text-decoration: none;
  color: var(--db-adaptive-on-bg-basic-emphasis-90-default);
  font-size: 14.5px;
}
.fx-nav svg {
  color: var(--db-adaptive-on-bg-basic-emphasis-80-default);
  flex: none;
}
.fx-nav:hover { background: var(--db-adaptive-bg-basic-transparent-hovered); }
.fx-nav[aria-current="page"],
.fx-nav[aria-current="location"] {
  background: var(--db-adaptive-bg-basic-level-3-default);
  color: var(--db-adaptive-on-bg-basic-emphasis-100-default);
  font-weight: 500;
}
.fx-nav[aria-current="page"] svg,
.fx-nav[aria-current="location"] svg { color: var(--db-adaptive-on-bg-basic-emphasis-100-default); }
.fx-ws-entry {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.fx-ws-badge {
  width: 24px;
  height: 24px;
  border-radius: 6px;
  flex: none;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 12px;
  font-weight: 600;
  background: var(--db-adaptive-bg-basic-level-3-default);
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
  color: var(--db-adaptive-on-bg-basic-emphasis-90-default);
}
.fx-ws-badge[data-tone="accent"] {
  border-color: var(--fx-accent);
  color: var(--fx-accent);
  background: var(--fx-accent-soft);
}
.fx-ws-badge[data-tone="attention"] {
  border-color: var(--fx-attention);
  color: var(--fx-attention);
  background: var(--fx-attention-soft);
}
.fx-ws-badge[data-tone="critical"] {
  border-color: var(--fx-critical);
  color: var(--fx-critical);
  background: var(--fx-critical-soft);
}
.fx-ws-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  margin-left: auto;
  flex: none;
  background: var(--db-adaptive-on-bg-basic-emphasis-60-default);
}
.fx-ws-dot[data-tone="accent"] { background: var(--fx-accent); }
.fx-ws-dot[data-tone="attention"] { background: var(--fx-attention); }
.fx-ws-dot[data-tone="critical"] { background: var(--fx-critical); }
.fx-side-sub {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding-left: 34px;
  margin-bottom: 4px;
}
.fx-subnav {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  height: 30px;
  padding: 0 10px;
  border-radius: 6px;
  font-size: 13.5px;
  color: var(--db-adaptive-on-bg-basic-emphasis-80-default);
  text-decoration: none;
}
.fx-subnav:hover {
  background: var(--db-adaptive-bg-basic-transparent-hovered);
  color: var(--fx-link);
}
.fx-ext {
  font-size: 12px;
  color: var(--db-adaptive-on-bg-basic-emphasis-70-default);
  flex: none;
}
.fx-nav-comp { position: relative; }
.fx-nav-comp .fx-ext { margin-left: auto; }
.fx-comp-badge {
  border-radius: 999px;
  border-color: var(--db-adaptive-on-bg-basic-emphasis-60-default);
  color: var(--fx-link);
  background: var(--db-adaptive-bg-basic-level-2-default);
}
.fx-nav-comp:hover .fx-comp-badge {
  border-color: var(--fx-accent);
  color: var(--fx-accent);
  background: var(--fx-accent-soft);
}
.fx-side-portal {
  margin-top: auto;
  padding-top: 12px;
  border-top: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
}
.fx-portal-link { font-size: 14px; color: var(--fx-link); }
.fx-portal-link svg { color: var(--fx-link); }

.fx-main {
  position: relative;
  min-width: 0;
  display: flex;
  flex-direction: column;
}
.wrap {
  max-width: 1120px;
  width: 100%;
  margin: 0 auto;
  padding: 0 28px;
}
.topbar {
  position: sticky;
  top: 0;
  z-index: 10;
  background: var(--db-adaptive-bg-basic-level-1-default);
  border-bottom: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
  padding: 14px 28px;
}
.topbar-inner {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 20px;
  flex-wrap: wrap;
  max-width: 1120px;
  margin: 0 auto;
}
.topbar-title { flex: 1 1 420px; min-width: 0; }
.topbar h1 {
  margin: 0;
  font-size: 22px;
  font-weight: 600;
  letter-spacing: -0.02em;
  line-height: 1.2;
}
.muted-sep { color: var(--db-adaptive-on-bg-basic-emphasis-60-default); font-weight: 400; }
.subtitle {
  margin: 6px 0 0;
  font-size: 14px;
  color: var(--db-adaptive-on-bg-basic-emphasis-80-default);
}
.subtitle code {
  background: var(--db-adaptive-bg-basic-level-3-default);
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-40-default);
  padding: 1px 6px;
  border-radius: 5px;
  color: var(--db-adaptive-on-bg-basic-emphasis-90-default);
}
.topbar-actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  margin-left: auto;
}
.fx-avatar {
  width: 32px;
  height: 32px;
  border-radius: 50%;
  flex: none;
  background: var(--db-adaptive-bg-basic-level-3-default);
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-weight: 600;
  font-size: 13.5px;
  color: var(--db-adaptive-on-bg-basic-emphasis-100-default);
}
.profile-menu {
  position: relative;
}
.user-pill {
  anchor-name: --identity-trigger;
  display: inline-flex;
  align-items: center;
  gap: 10px;
  background: var(--db-adaptive-bg-basic-level-2-default);
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
  border-radius: var(--fx-radius-sm);
  padding: 5px 12px 5px 8px;
  text-align: left;
  cursor: pointer;
}
.user-pill:hover {
  border-color: var(--fx-accent);
}
.user-pill-text {
  display: flex;
  flex-direction: column;
  line-height: 1.25;
}
.user-label {
  display: block;
  font-size: 11.5px;
  color: var(--db-adaptive-on-bg-basic-emphasis-70-default);
}
.user-name {
  font-size: 14.5px;
  font-weight: 500;
  color: var(--db-adaptive-on-bg-basic-emphasis-100-default);
}
.caret {
  font-size: 12px;
  color: var(--db-adaptive-on-bg-basic-emphasis-70-default);
  margin-left: 2px;
}
.profile-popover {
  box-sizing: border-box;
  position: fixed;
  inset: 72px 24px auto auto;
  margin: 0;
  width: 340px;
  max-width: calc(100vw - 32px);
  max-height: calc(100vh - 96px);
  overflow-y: auto;
  overflow-x: hidden;
  background: var(--db-adaptive-bg-basic-level-2-default);
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-60-default);
  border-radius: var(--fx-radius);
  padding: 14px 16px;
  color: var(--db-adaptive-on-bg-basic-emphasis-100-default);
  box-shadow: 0 12px 32px rgba(0, 0, 0, .55);
}
@position-try --viewport-fit {
  left: 12px;
  right: 12px;
  width: auto;
}
@position-try --viewport-fit-above {
  top: auto;
  bottom: calc(anchor(top) + 8px);
  left: 12px;
  right: 12px;
  width: auto;
}
@supports (position-anchor: --identity-trigger) and (top: anchor(bottom)) {
  .profile-popover {
    position-anchor: --identity-trigger;
    inset: auto;
    top: calc(anchor(bottom) + 8px);
    right: anchor(right);
    position-try-fallbacks: flip-inline, flip-block, --viewport-fit, --viewport-fit-above;
  }
}
.profile-popover:not(:popover-open) {
  display: none;
}
.profile-popover:popover-open {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.profile-section {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}
.profile-kicker {
  font-size: 11.5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: .04em;
  color: var(--db-adaptive-on-bg-basic-emphasis-70-default);
}
.profile-display {
  font-size: 15px;
  font-weight: 600;
  color: var(--db-adaptive-on-bg-basic-emphasis-100-default);
  overflow-wrap: anywhere;
}
.profile-sub {
  font-size: 12.5px;
  color: var(--db-adaptive-on-bg-basic-emphasis-80-default);
  overflow-wrap: anywhere;
}
.profile-groups {
  list-style: none;
  margin: 4px 0 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
  max-height: 220px;
  overflow-y: auto;
}
.profile-groups li {
  background: var(--db-adaptive-bg-basic-level-1-default);
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-40-default);
  border-radius: 6px;
  padding: 4px 8px;
  overflow-wrap: anywhere;
}
.profile-groups code { font-size: 12.5px; color: var(--db-adaptive-on-bg-basic-emphasis-90-default); }
.profile-empty {
  font-size: 13px;
  color: var(--db-adaptive-on-bg-basic-emphasis-70-default);
}
.profile-footer {
  padding-top: 10px;
  border-top: 1px solid var(--db-adaptive-on-bg-basic-emphasis-40-default);
  min-width: 0;
}
.profile-account-link {
  box-sizing: border-box;
  display: flex;
  width: 100%;
  max-width: 100%;
  justify-content: center;
}
.signout-btn {
  height: 44px;
  padding: 0 14px;
  font-size: 14.5px;
}
main.wrap { padding-top: 22px; padding-bottom: 32px; }
.stream-card { scroll-margin-top: 96px; }
@media (max-width: 900px) {
  .fx-shell {
    grid-template-columns: 1fr;
  }
  .fx-side {
    position: static;
    height: auto;
    border-right: 0;
    border-bottom: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
    padding: 12px 14px;
    gap: 10px;
  }
  .fx-side-toggle { display: none; }
  .fx-btn.fx-nav-toggle { display: inline-flex; }
  #sidebar-toggle:not(:checked) ~ .fx-side :is(.fx-switch, .fx-nav-links, .fx-side-portal) {
    display: none;
  }
  .topbar { position: static; padding: 12px 16px; }
  .wrap { padding: 0 16px; }
}
.mb-karte {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 18px 20px;
  border-radius: var(--fx-radius);
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
  background: var(--db-adaptive-bg-basic-level-2-default);
}
.quickstart { margin-bottom: 24px; gap: 10px; }
.qs-title {
  font-size: 14px;
  font-weight: 500;
  color: var(--db-adaptive-on-bg-basic-emphasis-80-default);
}
.qs-steps {
  margin: 0;
  padding-left: 20px;
  font-size: 15px;
  color: var(--db-adaptive-on-bg-basic-emphasis-90-default);
}
.qs-steps li { margin: 4px 0; }
.qs-steps code {
  background: var(--db-adaptive-bg-basic-level-3-default);
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-40-default);
  padding: 1px 6px;
  border-radius: 5px;
  color: var(--db-adaptive-on-bg-basic-emphasis-100-default);
}
.qs-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 20px;
  padding-top: 10px;
  border-top: 1px solid var(--db-adaptive-on-bg-basic-emphasis-40-default);
  font-size: 13.5px;
  color: var(--db-adaptive-on-bg-basic-emphasis-80-default);
}
.qs-meta > span { min-width: 0; max-width: 100%; }
.qs-meta strong { font-weight: 500; color: var(--db-adaptive-on-bg-basic-emphasis-70-default); }
.qs-meta code { color: var(--db-adaptive-on-bg-basic-emphasis-100-default); overflow-wrap: anywhere; }
.section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 14px;
}
.section-head h2 {
  margin: 0;
  font-size: 19px;
  font-weight: 600;
  letter-spacing: -0.01em;
}
.stream-grid {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.components-section {
  margin-top: 28px;
  scroll-margin-top: 96px;
}
.component-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(320px, 100%), 1fr));
  gap: 16px;
}
.component-card {
  min-width: 0;
  gap: 10px;
  scroll-margin-top: 96px;
}
.component-card-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  flex-wrap: wrap;
}
.component-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  min-width: 0;
  flex: 1 1 180px;
}
.component-name {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
  letter-spacing: -0.015em;
  overflow-wrap: anywhere;
}
.component-launch {
  height: 36px;
  padding: 0 14px;
  font-size: 14px;
  flex: none;
}
.component-desc {
  margin: 0;
  font-size: 14.5px;
  color: var(--db-adaptive-on-bg-basic-emphasis-80-default);
  overflow-wrap: anywhere;
}
.component-meta {
  margin-top: auto;
  padding-top: 8px;
  border-top: 1px solid var(--db-adaptive-on-bg-basic-emphasis-40-default);
  min-width: 0;
}
.component-meta code {
  font-size: 12.5px;
  color: var(--db-adaptive-on-bg-basic-emphasis-70-default);
  overflow-wrap: anywhere;
}
.card-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 14px;
  flex-wrap: wrap;
}
.stream-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.stream-name {
  margin: 0 4px 0 0;
  font-size: 20px;
  font-weight: 600;
  letter-spacing: -0.015em;
}
.fx-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 28px;
  padding: 0 10px;
  border-radius: 6px;
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
  font-size: 14px;
  font-weight: 500;
  white-space: nowrap;
  color: var(--db-adaptive-on-bg-basic-emphasis-90-default);
}
.fx-chip[data-tone="attention"] {
  color: var(--db-adaptive-on-bg-basic-emphasis-100-default);
  background: var(--fx-attention-soft);
  border-color: transparent;
}
.fx-chip[data-tone="accent"] {
  color: var(--fx-accent);
  background: var(--fx-accent-soft);
  border-color: transparent;
}
.fx-chip[data-tone="critical"] {
  color: var(--db-adaptive-on-bg-basic-emphasis-100-default);
  background: var(--fx-critical-soft);
  border-color: transparent;
}
.fx-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  height: 40px;
  padding: 0 16px;
  border-radius: var(--fx-radius-sm);
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
  background: var(--db-adaptive-bg-basic-level-1-default);
  color: var(--db-adaptive-on-bg-basic-emphasis-100-default);
  font-size: 15.5px;
  font-weight: 500;
  cursor: pointer;
  text-decoration: none;
  white-space: nowrap;
}
.fx-btn:hover { border-color: var(--db-adaptive-on-bg-basic-emphasis-70-default); }
.fx-btn[data-variant="primary"] {
  background: var(--fx-accent);
  border-color: var(--fx-accent);
  color: var(--fx-on-accent);
}
.fx-btn[data-variant="primary"]:hover {
  border-color: var(--fx-link);
}
.notice {
  font-size: 14.5px;
  padding: 10px 14px;
  border-radius: var(--fx-radius-sm);
  color: var(--db-adaptive-on-bg-basic-emphasis-90-default);
}
.notice strong { font-weight: 600; color: var(--db-adaptive-on-bg-basic-emphasis-100-default); }
.notice-sleep {
  border: 1px dashed var(--db-adaptive-on-bg-basic-emphasis-60-default);
  background: var(--db-adaptive-bg-basic-level-1-default);
}
.notice-drain {
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
  border-left: 3px solid var(--fx-attention);
  background: var(--db-adaptive-bg-basic-level-3-default);
}
.notice-budget-warn {
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
  border-left: 3px solid var(--fx-attention);
  background: var(--fx-attention-soft);
}
.notice-budget-suspend {
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
  border-left: 3px solid var(--fx-critical);
  background: var(--fx-critical-soft);
}
.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(340px, 100%), 1fr));
  gap: 12px 24px;
  margin: 0;
  padding: 12px 16px;
  background: var(--db-adaptive-bg-basic-level-1-default);
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-40-default);
  border-radius: var(--fx-radius-sm);
}
.meta-grid dt {
  font-size: 13px;
  font-weight: 500;
  color: var(--db-adaptive-on-bg-basic-emphasis-70-default);
  margin-bottom: 2px;
}
.meta-grid dd {
  margin: 0;
  font-size: 14px;
  color: var(--db-adaptive-on-bg-basic-emphasis-100-default);
  overflow-wrap: anywhere;
}
.cmd-block { display: flex; flex-direction: column; gap: 6px; }
.cmd-label {
  font-size: 13.5px;
  font-weight: 500;
  color: var(--db-adaptive-on-bg-basic-emphasis-80-default);
}
.cmd-hint { font-weight: 400; color: var(--db-adaptive-on-bg-basic-emphasis-70-default); }
pre.cmd {
  margin: 0;
  background: var(--db-adaptive-bg-basic-level-1-default);
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
  color: var(--db-adaptive-on-bg-basic-emphasis-100-default);
  padding: 12px 14px;
  border-radius: var(--fx-radius-sm);
  overflow-x: auto;
  line-height: 1.45;
  user-select: all;
  -webkit-user-select: all;
}
.links-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  padding-top: 10px;
  border-top: 1px solid var(--db-adaptive-on-bg-basic-emphasis-40-default);
}
.ar-beleg {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  max-width: 100%;
  min-height: 32px;
  padding: 4px 10px;
  border-radius: 6px;
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
  background: var(--db-adaptive-bg-basic-level-1-default);
  color: var(--fx-link);
  text-decoration: none;
  font-size: 14px;
}
.ar-beleg:hover {
  border-color: var(--fx-accent);
  color: var(--fx-accent);
  background: var(--fx-accent-soft);
}
.link-tag {
  font-size: 12px;
  font-weight: 500;
  color: var(--db-adaptive-on-bg-basic-emphasis-80-default);
  background: var(--db-adaptive-bg-basic-level-3-default);
  padding: 1px 7px;
  border-radius: 4px;
}
.ar-beleg code { font-size: 12.5px; color: inherit; }
.empty-state {
  background: var(--db-adaptive-bg-basic-level-2-default);
  border: 1px dashed var(--db-adaptive-on-bg-basic-emphasis-60-default);
  border-radius: var(--fx-radius);
  padding: 36px 24px;
  text-align: center;
}
.empty-state h3 { margin: 0 0 8px; font-size: 18px; font-weight: 600; }
.empty-state p {
  margin: 0;
  font-size: 15px;
  color: var(--db-adaptive-on-bg-basic-emphasis-80-default);
}
.qs-empty {
  margin: 0;
  font-size: 14.5px;
  color: var(--db-adaptive-on-bg-basic-emphasis-80-default);
}
.hero-actions {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.hero-list {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
}
.app-launch {
  gap: 6px;
}
.fx-btn[data-variant="primary"] .fx-code {
  color: var(--fx-on-accent);
  opacity: .85;
}
.kubectl-drawer {
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-40-default);
  border-radius: var(--fx-radius-sm);
  background: var(--db-adaptive-bg-basic-level-1-default);
}
.kubectl-drawer-summary {
  list-style: none;
  cursor: pointer;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  padding: 10px 14px;
  font-size: 14px;
  font-weight: 500;
  color: var(--db-adaptive-on-bg-basic-emphasis-90-default);
}
.kubectl-drawer-summary::-webkit-details-marker { display: none; }
.kubectl-drawer-summary:hover {
  background: var(--db-adaptive-bg-basic-transparent-hovered);
}
.kubectl-drawer-hint {
  font-size: 12.5px;
  font-weight: 400;
  color: var(--db-adaptive-on-bg-basic-emphasis-70-default);
}
.kubectl-drawer-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 12px 14px 14px;
  border-top: 1px solid var(--db-adaptive-on-bg-basic-emphasis-40-default);
}
.kubectl-drawer-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
}
.app-pill-paused {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 6px 12px;
  border-radius: var(--fx-radius-sm);
  border: 1px solid var(--db-adaptive-on-bg-basic-emphasis-50-default);
  background: var(--db-adaptive-bg-basic-level-3-default);
  color: var(--db-adaptive-on-bg-basic-emphasis-70-default);
  font-size: 13px;
}
.footer {
  padding-top: 4px;
  padding-bottom: 28px;
  font-size: 13px;
  color: var(--db-adaptive-on-bg-basic-emphasis-70-default);
  text-align: center;
}"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html_xss_payloads_and_renders_dark_v3_copy() {
        let view = ConnectPageView {
            installation_name: "kestrel-eu".to_owned(),
            factory_name: "kestrel".to_owned(),
            connect_hostname: "connect.streams.kestrel.example.org".to_owned(),
            identity_issuer: "https://id.kestrel.example.org/realms/kestrel".to_owned(),
            caller_display_name: "<script>alert('xss')</script>\"&".to_owned(),
            caller_user: "uid-<xss>".to_owned(),
            caller_groups: vec!["/kestrel/orchard/gitops".to_owned()],
            account_console_url: Some("https://id.kestrel.example.org/realms/kestrel/account".to_owned()),
            sign_out_url: "/oauth2/sign_out?rd=https%3A%2F%2Fid.kestrel.example.org%2Frealms%2Fkestrel%2Fprotocol%2Fopenid-connect%2Flogout".to_owned(),
            has_custom_identity_ca: false,
            components: Vec::new(),
            streams: vec![StreamConnectCard {
                name: "orchard".to_owned(),
                lifecycle: Lifecycle::Active,
                access: AccessMode::Gitops,
                runtime: None,
                has_kubectl_access: true,
                uses_kernel: false,
                entry_host: "orchard.streams.kestrel.example.org".to_owned(),
                app_host: None,
                server_url: "https://orchard.streams.kestrel.example.org".to_owned(),
                login_client_id: "stream-orchard-login".to_owned(),
                access_group: "/kestrel/orchard/gitops".to_owned(),
                connect_command: "kubectl --kubeconfig ./nexus-orchard.kubeconfig get namespaces"
                    .to_owned(),
                kubeconfig_filename: "nexus-orchard.kubeconfig".to_owned(),
                kubeconfig_path: "/kubeconfig/orchard".to_owned(),
                identity_group_url: Some("javascript:alert(1)".to_owned()),
                rights_file_link: Some(RightsFileLink {
                    repo_path: "streams/orchard.yaml".to_owned(),
                    url: "https://git.kestrel.example.org/kestrel/declarations/src/branch/main/streams/orchard.yaml".to_owned(),
                }),
                applications: Vec::new(),
                terminal: None,
                desktop: None,
                budget: None,
            }],
        };

        let html = render_connect_page_html(&view);
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;&quot;&amp;"));
        // Unsafe javascript: URL is dropped structurally by validate_safe_https_link.
        assert!(!html.contains("javascript:"));
        assert!(html.contains("<title>kestrel-eu &middot; Connect</title>"));
        assert!(html.contains("href=\"/kubeconfig/orchard\""));
        assert!(html.contains("streams/orchard.yaml"));
        assert!(html.contains("<dt>OIDC client</dt>"));
        // Native zero-JS HTML popover="auto" identity menu + zero-JS collapsible left sidebar + Account Console + Sign out.
        assert!(html.contains("popovertarget=\"identity-menu\""));
        assert!(html.contains(
            "<div id=\"identity-menu\" class=\"profile-popover\" popover=\"auto\" role=\"dialog\""
        ));
        assert!(!html.contains("<details class=\"profile-menu\">"));
        assert!(html.contains("<a class=\"fx-skip\" href=\"#accessible-workspaces\">"));
        assert!(html.contains("aria-current=\"location\""));
        assert!(html.contains("<input type=\"checkbox\" id=\"sidebar-toggle\""));
        assert!(html.contains("<label for=\"sidebar-toggle\" class=\"fx-side-toggle\""));
        assert!(html.contains("<label for=\"sidebar-toggle\" class=\"fx-btn fx-nav-toggle\""));
        assert!(html.contains(
            "position-try-fallbacks: flip-inline, flip-block, --viewport-fit, --viewport-fit-above;"
        ));
        assert!(html.contains("@media (min-width: 901px)"));
        assert!(html.contains("scroll-margin-top: 96px;"));
        assert!(html.contains("href=\"#stream-orchard\""));
        assert!(html.contains("box-sizing: border-box;"));
        assert!(html.contains("uid-&lt;xss&gt;"));
        assert!(html.contains("/kestrel/orchard/gitops"));
        assert!(html.contains("href=\"https://id.kestrel.example.org/realms/kestrel/account\""));
        assert!(html.contains("href=\"/oauth2/sign_out?rd=https%3A%2F%2Fid.kestrel.example.org"));
        // Internal labels removed per owner/coordinator design review.
        assert!(!html.contains("(D19)"));
        assert!(!html.contains("Workspace Layer"));
        assert!(!html.contains("Kubeconfig CA pending"));
        // Dark v3 design tokens present, zero animations or external font requests.
        assert!(html.contains("--db-adaptive-bg-basic-level-1-default: #121212;"));
        assert!(html.contains("--fx-accent: #3FA9A1;"));
        assert!(!html.contains("@font-face"));
        assert!(!html.contains("@keyframes"));
        assert!(!html.contains("transition:"));
        assert!(!html.contains("animation:"));
    }

    #[test]
    fn renders_budget_chips_notices_and_escapes_allocation_key_without_person_names() {
        use workspace_model::budgets::{BudgetCurrency, BudgetState};

        let make_card = |name: &str, budget: StreamBudgetCard| StreamConnectCard {
            name: name.to_owned(),
            lifecycle: Lifecycle::Active,
            access: AccessMode::Gitops,
            runtime: None,
            has_kubectl_access: true,
            uses_kernel: true,
            entry_host: format!("{name}.streams.kestrel.example.org"),
            app_host: None,
            server_url: format!("https://{name}.streams.kestrel.example.org"),
            login_client_id: format!("stream-{name}-login"),
            access_group: format!("/kestrel/{name}/gitops"),
            connect_command: format!("kubectl --kubeconfig ./nexus-{name}.kubeconfig get pods"),
            kubeconfig_filename: format!("nexus-{name}.kubeconfig"),
            kubeconfig_path: format!("/kubeconfig/{name}"),
            identity_group_url: None,
            rights_file_link: None,
            applications: Vec::new(),
            terminal: None,
            desktop: None,
            budget: Some(budget),
        };

        let view = ConnectPageView {
            installation_name: "kestrel-eu".to_owned(),
            factory_name: "kestrel".to_owned(),
            connect_hostname: "connect.streams.kestrel.example.org".to_owned(),
            identity_issuer: "https://id.kestrel.example.org/realms/kestrel".to_owned(),
            caller_display_name: "Signed-in user".to_owned(),
            caller_user: "uid-user".to_owned(),
            caller_groups: vec!["/kestrel/warn-stream/gitops".to_owned()],
            account_console_url: Some(
                "https://id.kestrel.example.org/realms/kestrel/account".to_owned(),
            ),
            sign_out_url: "/oauth2/sign_out".to_owned(),
            has_custom_identity_ca: false,
            components: Vec::new(),
            streams: vec![
                make_card(
                    "warn-stream",
                    StreamBudgetCard {
                        board_item: 17,
                        allocation_key: "ALLOC-<script>17</script>".to_owned(),
                        currency: Some(BudgetCurrency::Eur),
                        month: "2026-11".to_owned(),
                        monthly_budget_cents: Some(100_000),
                        spent_cents: Some(82_550),
                        provisional: true,
                        state: BudgetState::Warning,
                    },
                ),
                make_card(
                    "susp-stream",
                    StreamBudgetCard {
                        board_item: 19,
                        allocation_key: "ALLOC-19".to_owned(),
                        currency: Some(BudgetCurrency::Usd),
                        month: "2026-11".to_owned(),
                        monthly_budget_cents: Some(50_000),
                        spent_cents: Some(50_000),
                        provisional: false,
                        state: BudgetState::Suspended,
                    },
                ),
                make_card(
                    "cold-susp-stream",
                    StreamBudgetCard {
                        board_item: 23,
                        allocation_key: String::new(),
                        currency: None,
                        month: "2026-11".to_owned(),
                        monthly_budget_cents: None,
                        spent_cents: None,
                        provisional: true,
                        state: BudgetState::Suspended,
                    },
                ),
            ],
        };

        let html = render_connect_page_html(&view);
        assert!(!html.contains("<script>"));
        assert!(html.contains("ALLOC-&lt;script&gt;17&lt;/script&gt;"));
        assert!(html.contains("budget: warning"));
        assert!(html.contains("budget: suspended"));
        assert!(html.contains("#17"));
        assert!(html.contains("EUR 825.50 / EUR 1000.00"));
        assert!(html.contains("(provisional)"));
        assert!(html.contains("USD 500.00 / USD 500.00"));
        assert!(html.contains("budget figures unavailable"));
        assert!(html.contains("Unavailable &middot; suspended"));
        assert!(html.contains(
            "<strong>budget-suspended</strong> for <code class=\"fx-code\">2026-11</code>"
        ));
        assert!(html.contains("four-eyes-approved pull request"));
        assert!(!html.contains("PspElement"));
        assert!(!html.contains("Kostenstelle"));
    }

    #[test]
    fn renders_ws_ux4a_workspace_first_hero_chips_and_kubectl_drawer() {
        use workspace_model::declarations::{DesktopCodexMode, DesktopRoutingJudge};

        let make_view = |has_kubectl: bool, lifecycle: Lifecycle| {
            ConnectPageView {
            installation_name: "kestrel-eu".to_owned(),
            factory_name: "kestrel".to_owned(),
            connect_hostname: "connect.streams.kestrel.example.org".to_owned(),
            identity_issuer: "https://id.kestrel.example.org/realms/kestrel".to_owned(),
            caller_display_name: "Workspace User".to_owned(),
            caller_user: "uid-user".to_owned(),
            caller_groups: vec!["/kestrel/meadow/dev".to_owned()],
            account_console_url: Some(
                "https://id.kestrel.example.org/realms/kestrel/account".to_owned(),
            ),
            sign_out_url: "/oauth2/sign_out".to_owned(),
            has_custom_identity_ca: true,
            components: Vec::new(),
            streams: vec![StreamConnectCard {
                name: "meadow".to_owned(),
                lifecycle,
                access: AccessMode::Gitops,
                runtime: Some(RuntimeKind::Sandboxed),
                has_kubectl_access: has_kubectl,
                uses_kernel: false,
                entry_host: "meadow.streams.kestrel.example.org".to_owned(),
                app_host: Some("meadow.apps.kestrel.example.org".to_owned()),
                server_url: "https://meadow.streams.kestrel.example.org".to_owned(),
                login_client_id: "stream-meadow-login".to_owned(),
                access_group: "/kestrel/meadow/gitops".to_owned(),
                connect_command: "kubectl --kubeconfig ./nexus-meadow.kubeconfig get namespaces"
                    .to_owned(),
                kubeconfig_filename: "nexus-meadow.kubeconfig".to_owned(),
                kubeconfig_path: "/kubeconfig/meadow".to_owned(),
                identity_group_url: Some(
                    "https://id.kestrel.example.org/admin/kestrel/console/#/kestrel/groups"
                        .to_owned(),
                ),
                rights_file_link: Some(RightsFileLink {
                    repo_path: "streams/meadow.yaml".to_owned(),
                    url: "https://git.kestrel.example.org/kestrel/declarations/src/branch/main/streams/meadow.yaml".to_owned(),
                }),
                applications: vec![AppLaunchLink {
                    service: "docs-ui".to_owned(),
                    path: "/docs/".to_owned(),
                    url: "https://meadow.apps.kestrel.example.org/docs/".to_owned(),
                }],
                terminal: Some(TerminalLaunchLink {
                    service: "terminal-broker".to_owned(),
                    path: "/terminal/".to_owned(),
                    url: "https://meadow.apps.kestrel.example.org/terminal/".to_owned(),
                    allow_native_attach: true,
                    cockpit_split_pane: true,
                }),
                desktop: Some(DesktopLaunchLink {
                    service: "terminal-broker".to_owned(),
                    path: "/desktop/".to_owned(),
                    url: "https://meadow.apps.kestrel.example.org/desktop/".to_owned(),
                    codex_mode: DesktopCodexMode::Tab,
                    storage_mode: DesktopStorageMode::BrowserCache,
                    routing_judge: DesktopRoutingJudge::TableOnly,
                    work_volume_mode: DesktopWorkVolumeMode::PersistentPerUser,
                    work_volume_size: Some("20Gi<xss>".to_owned()),
                }),
                budget: None,
            }],
        }
        };

        // 1. User with desktop + terminal + app + kubectl sees hero launch buttons BEFORE collapsible kubectl drawer.
        let full_html = render_connect_page_html(&make_view(true, Lifecycle::Active));
        assert!(!full_html.contains("<script"));
        assert!(full_html.contains("Accessible Workspaces"));
        assert!(full_html.contains("1 Workspace"));
        assert!(full_html.contains("<span class=\"fx-chip\">sandboxed</span>"));
        assert!(full_html.contains("desktop: hybrid"));
        assert!(full_html.contains("codexMode: tab"));
        assert!(full_html.contains("storage: persistent (20Gi&lt;xss&gt;)"));
        assert!(full_html.contains("cache: browser"));
        let desktop_pos = full_html
            .find("Open Desktop")
            .expect("Open Desktop primary CTA must render");
        let terminal_pos = full_html
            .find("Open Terminal")
            .expect("Open Terminal CTA must render");
        let app_pos = full_html
            .find("Open docs-ui")
            .expect("Open docs-ui CTA must render");
        let drawer_pos = full_html
            .find("<details class=\"kubectl-drawer\">")
            .expect("kubectl drawer must render when has_kubectl_access == true");
        assert!(
            desktop_pos < terminal_pos && terminal_pos < app_pos && app_pos < drawer_pos,
            "workspace-first order must be Desktop -> Terminal -> App -> kubectl drawer"
        );
        assert!(full_html.contains("desktop-launch\" data-variant=\"primary\""));
        assert!(full_html.contains("href=\"/kubeconfig/meadow\""));
        assert!(full_html.contains("Private Issuer CA"));

        // 2. Non-kubectl caller sees hero launch buttons, ZERO kubectl drawer, and ZERO kubectl quickstart prose.
        let ws_only_html = render_connect_page_html(&make_view(false, Lifecycle::Active));
        let ws_only_body = ws_only_html
            .split_once("</style>")
            .expect("rendered HTML must contain inline style block")
            .1;
        assert!(ws_only_body.contains("Open Desktop"));
        assert!(ws_only_body.contains("Open Terminal"));
        assert!(ws_only_body.contains("Open docs-ui"));
        assert!(!ws_only_body.contains("<details class=\"kubectl-drawer\""));
        assert!(!ws_only_body.contains("Download kubeconfig"));
        assert!(!ws_only_body.contains("kubectl"));
        assert!(!ws_only_body.contains("Private Issuer CA"));

        // 3. Sleeping Stream degrades desktop/terminal/app links to non-clickable paused badges.
        let sleep_html = render_connect_page_html(&make_view(false, Lifecycle::Sleeping));
        assert!(!sleep_html.contains("Open Desktop"));
        assert!(!sleep_html.contains("Open Terminal"));
        assert!(!sleep_html.contains("Open docs-ui"));
        assert!(sleep_html.contains("paused (sleeping)"));
    }

    #[test]
    fn renders_optional_installation_components_and_omits_when_empty_or_unsafe() {
        let base_view =
            |caller_groups: Vec<String>, components: Vec<ConnectComponentLink>| ConnectPageView {
                installation_name: "kestrel-eu".to_owned(),
                factory_name: "kestrel".to_owned(),
                connect_hostname: "connect.streams.kestrel.example.org".to_owned(),
                identity_issuer: "https://id.kestrel.example.org/realms/kestrel".to_owned(),
                caller_display_name: "Portal User".to_owned(),
                caller_user: "uid-portal".to_owned(),
                caller_groups,
                account_console_url: Some(
                    "https://id.kestrel.example.org/realms/kestrel/account".to_owned(),
                ),
                sign_out_url: "/oauth2/sign_out".to_owned(),
                has_custom_identity_ca: false,
                streams: Vec::new(),
                components,
            };
        let member_groups = vec!["/kestrel/meadow/dev".to_owned()];

        // 1. Omitted / empty components renders zero component DOM or sidebar group.
        let empty_html = render_connect_page_html(&base_view(member_groups.clone(), Vec::new()));
        let empty_body = empty_html.split_once("</style>").unwrap().1;
        assert!(!empty_body.contains("installation-components"));
        assert!(!empty_body.contains("Installation Components"));
        assert!(!empty_body.contains("fx-nav-comp"));

        // 2. Caller with zero installation-scoped groups sees ZERO components (prevents
        //    cross-factory enumeration under `--email-domain=*`).
        let no_groups_html = render_connect_page_html(&base_view(
            Vec::new(),
            vec![ConnectComponentLink {
                id: "catalog".to_owned(),
                label: "Catalog".to_owned(),
                url: "https://portal.apps.kestrel.example.org/catalog/".to_owned(),
                description: Some("Signed installation policies.".to_owned()),
                category: Some("Governance".to_owned()),
            }],
        ));
        let no_groups_body = no_groups_html.split_once("</style>").unwrap().1;
        assert!(!no_groups_body.contains("installation-components"));
        assert!(!no_groups_body.contains("fx-nav-comp"));
        assert!(!no_groups_body.contains("portal.apps.kestrel.example.org"));

        // 3. Only unsafe component URLs or zero-secret guard markers -> dropped structurally with
        //    zero empty section / dead links.
        let unsafe_only_html = render_connect_page_html(&base_view(
            member_groups.clone(),
            vec![
                ConnectComponentLink {
                    id: "bad-js".to_owned(),
                    label: "Bad JS".to_owned(),
                    url: "javascript:alert(1)".to_owned(),
                    description: None,
                    category: None,
                },
                ConnectComponentLink {
                    id: "bad-http".to_owned(),
                    label: "Bad HTTP".to_owned(),
                    url: "http://catalog.example.org/".to_owned(),
                    description: None,
                    category: None,
                },
                ConnectComponentLink {
                    id: "bad-svc".to_owned(),
                    label: "Bad Svc".to_owned(),
                    url: "https://svc.stream-alpha.svc/".to_owned(),
                    description: None,
                    category: None,
                },
                ConnectComponentLink {
                    id: "bad-marker".to_owned(),
                    label: "Rotate API token: monthly".to_owned(),
                    url: "https://catalog.example.org/".to_owned(),
                    description: None,
                    category: None,
                },
            ],
        ));
        let unsafe_only_body = unsafe_only_html.split_once("</style>").unwrap().1;
        assert!(!unsafe_only_body.contains("installation-components"));
        assert!(!unsafe_only_body.contains("javascript:"));
        assert!(!unsafe_only_body.contains("Bad JS"));
        assert!(!unsafe_only_body.contains("bad-marker"));

        // 4. Valid components for authorized factory caller render in sidebar + main section with
        //    strict HTML escaping, deduplicated IDs, WCAG non-color rail badge distinction, zero
        //    JS, and zero unsafe links.
        let full_html = render_connect_page_html(&base_view(
            member_groups,
            vec![
                ConnectComponentLink {
                    id: "catalog".to_owned(),
                    label: "Rules & <Catalog>".to_owned(),
                    url: "https://portal.apps.kestrel.example.org/catalog/".to_owned(),
                    description: Some("Browse \"signed\" policies & timelines <ok>.".to_owned()),
                    category: Some("Governance & <Audit>".to_owned()),
                },
                // Duplicate id dropped cleanly even if constructed directly.
                ConnectComponentLink {
                    id: "catalog".to_owned(),
                    label: "Duplicate Catalog".to_owned(),
                    url: "https://dup.example.org/".to_owned(),
                    description: None,
                    category: None,
                },
                ConnectComponentLink {
                    id: "ledger".to_owned(),
                    label: "Ledger".to_owned(),
                    url: "https://ledger.kestrel.example.org:8443/overview".to_owned(),
                    description: None,
                    category: None,
                },
            ],
        ));
        let full_body = full_html.split_once("</style>").unwrap().1;
        assert!(!full_html.contains("<script"));
        assert!(!full_html.contains("@font-face"));
        assert!(!full_html.contains("@keyframes"));
        assert!(!full_html.contains("transition:"));
        assert!(!full_html.contains("animation:"));
        assert!(
            full_html
                .contains("#sidebar-toggle:checked ~ .fx-side a.fx-nav.fx-nav-comp > span.fx-ext")
        );
        assert!(full_html.contains("border-radius: 999px;"));
        assert!(full_body.contains("id=\"installation-components\""));
        assert!(full_body.contains("<h2>Installation Components</h2>"));
        assert!(full_body.contains("2 Components"));
        assert!(full_body.contains("Components (2)"));
        assert!(full_body.contains("id=\"component-catalog\" data-component=\"catalog\""));
        assert!(full_body.contains("id=\"component-ledger\" data-component=\"ledger\""));
        assert!(full_body.contains("Rules &amp; &lt;Catalog&gt;"));
        assert!(
            full_body.contains("Browse &quot;signed&quot; policies &amp; timelines &lt;ok&gt;.")
        );
        assert!(full_body.contains("Governance &amp; &lt;Audit&gt;"));
        assert!(full_body.contains(
            "href=\"https://portal.apps.kestrel.example.org/catalog/\" target=\"_blank\" rel=\"noopener noreferrer\""
        ));
        assert!(full_body.contains("portal.apps.kestrel.example.org/catalog/"));
        assert!(full_body.contains("ledger.kestrel.example.org:8443/overview"));
        assert!(!full_body.contains("Duplicate Catalog"));
    }
}
