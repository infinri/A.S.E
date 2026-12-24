"use strict";

window.ASESystem = (() => {
  let clearProjectToken = () => {};
  window.addEventListener?.("pagehide", () => clearProjectToken());
  window.addEventListener?.("hashchange", () => clearProjectToken());
  const repositories = {
    github: ["GitHub", "organization/repository"],
    gitlab: ["GitLab", "group/subgroup/repository"],
    bitbucket: ["Bitbucket", "workspace/repository"],
    azure: ["Azure DevOps", "organization/project/repository"]
  };
  function repositorySource(provider, source) {
    const value = source.trim();
    if (value.includes("://")) {
      const https = value.startsWith("git+") ? value.slice(4) : value;
      const url = URL.canParse(https) ? new URL(https) : null;
      if (url?.protocol !== "https:" || url.pathname === "/" ||
          url.username || url.password || /[?#]/.test(https)) {
        throw new Error("Enter an HTTPS repository URL with a repository path. Leave credentials, query parameters and fragments out.");
      }
      return value.startsWith("git+") ? "git+" + url.href : url.href;
    }
    const prefix = Object.keys(repositories).find(key => value.startsWith(key + ":"));
    const path = prefix ? value.slice(prefix.length + 1) : value;
    const selected = prefix || provider;
    if (!Object.hasOwn(repositories, selected) || !path.includes("/") || path.startsWith("/")) {
      const example = repositories[selected]?.[1];
      throw new Error(example ? "Enter an HTTPS repository URL or a repository path such as " + example + "." :
        "Enter a complete HTTPS repository URL.");
    }
    return selected + ":" + path;
  }

  const labels = {
    sqlite: "SQLite", postgresql: "PostgreSQL", mysql: "MySQL", mariadb: "MariaDB",
    slack: "Slack", teams: "Microsoft Teams", webhook: "HTTPS webhook", email: "Email",
    grype: "Grype", syft: "Syft", "cve-binary-tool": "CVE Binary Tool",
    degraded: "Needs attention", retry_wait: "Retry scheduled", due: "Work due",
    no_targets: "No projects registered", manual_only: "Manual monitoring only",
    partially_scheduled: "Some projects scheduled"
  };

  function display(value) {
    if (value == null || value === "") return "Unknown";
    if (Object.hasOwn(labels, value)) return labels[value];
    const text = String(value).replaceAll("_", " ");
    return text[0].toUpperCase() + text.slice(1);
  }

  function localTime(seconds) {
    if (!Number.isFinite(seconds)) return "Unknown";
    return new Date(seconds * 1000).toLocaleString();
  }

  function element(tag, value) {
    const node = document.createElement(tag);
    if (value !== undefined) node.textContent = value;
    return node;
  }

  function panel(container, heading) {
    const section = element("section");
    section.className = "panel";
    if (heading) section.append(element("h2", heading));
    container.append(section);
    return section;
  }

  function description(container, fields) {
    const summary = element("dl");
    summary.className = "system-summary";
    for (const [name, value] of fields) {
      const group = element("div");
      const detail = element("dd");
      detail.append(value ?? "Unknown");
      group.append(element("dt", name), detail);
      summary.append(group);
    }
    container.append(summary);
  }

  function projectLink(target, dashboard, title = dashboard.targets?.find(project => project.id === target)?.name || "Open project") {
    const link = element("a", title);
    const query = new URLSearchParams({target});
    const signIn = new URLSearchParams(location.search).get("sso") === "1" ? "?sso=1" : "";
    link.href = "/" + signIn + "#projects?" + query;
    if (dashboard.openProject) {
      link.addEventListener("click", event => {
        if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
        event.preventDefault();
        dashboard.openProject(target);
      });
    }
    return link;
  }

  function input(form, label, name, options = {}) {
    const control = element("input");
    Object.assign(control, {name, ...options});
    const field = element("label", label);
    if (control.type === "checkbox") field.prepend(control);
    else field.append(control);
    form.append(field);
    return control;
  }

  function bind(form, feedback, label, save, messages = {}) {
    const submit = element("button", label);
    submit.type = "submit";
    form.append(submit);
    form.addEventListener("submit", async event => {
      event.preventDefault();
      submit.disabled = true;
      feedback.textContent = "Saving…";
      delete feedback.dataset.tone;
      try {
        await save();
      } catch (error) {
        feedback.textContent = messages[error.status] ?? error.message;
        feedback.dataset.tone = "error";
      } finally {
        submit.disabled = false;
      }
    });
  }

  function configuration(container, settings, dashboard) {
    const ready = panel(container, "Configuration readiness");
    const checklist = element("dl");
    checklist.className = "configuration-readiness";
    for (const [label, state, requirement, configured, id] of [
      ["Service configuration", settings.profile_revision ? "Configured" : "Built-in defaults", "Host-managed", settings.profile_revision],
      ["Database", display(settings.database), "Required · Host-managed", false],
      ["Local scanner permissions", settings.trusted_local_providers ? "Enabled" : "Disabled", "Optional", settings.trusted_local_providers, "workerPermissionReadiness"],
      ["Business risk policies", settings.risk_activations ? "Configured" : "Not configured", "Optional · Host-managed", settings.risk_activations],
      ["Remediation deadlines", settings.remediation_sla ? "Configured" : "Not configured", "Optional · Host-managed", settings.remediation_sla],
      ["Managed project API tokens", settings.project_credentials?.enabled ? "Available" : "Unavailable", "Optional", settings.project_credentials?.enabled]
    ]) {
      const row = element("div"), term = element("dt", label), detail = element("dd");
      const status = dashboard.badge(state);
      if (configured) status.dataset.tone = "healthy";
      if (id) status.id = id;
      term.append(element("small", requirement));
      detail.append(status);
      row.append(term, detail);
      checklist.append(row);
    }
    ready.append(checklist);

    const general = panel(container, "General settings");
    description(general, [
      ["Version", settings.version],
      ["Database", display(settings.database)],
      ["Effective configuration", settings.profile_revision ? "Deployment profile" : "Built-in defaults"]
    ]);
    general.append(
      element("p", "The host administrator selects the deployment profile at service startup. It controls service credentials, database storage and worker defaults. Restart the affected service to change its profile path or database connection."),
      element("p", "A remote database receives A.S.E. records over the configured connection. The database configuration and credentials are managed on the host.")
    );
    const monitoring = element("a", "Manage project monitoring");
    monitoring.href = "#projects";
    general.append(monitoring);

    const access = panel(container, "Security and access");
    access.append(element("p", "Project and team grants define which projects each auditor can read. The host administrator manages externally provisioned grants and instance credentials. Restart the API service after changing startup access settings. These settings control access to existing data."));
    const targetNames = new Map((dashboard.targets || []).map(target => [target.id, target.name]));
    dashboard.evidence(access, "View access grants", () => dashboard.api("access", {signal:dashboard.signal}), grants => {
      const records = element("div");
      records.append(element("p", grants.instance_auditor_enabled ? "Instance auditor access is configured." : "Instance auditor access is optional and unconfigured."));
      dashboard.table(records, "Project and team access", ["Account", "Projects", "Teams", "Provisioning"],
        grants.project_accounts.map(account => [
          account.name,
          account.targets.map(id => targetNames.get(id) || "Project #" + id).join(", "),
          account.teams?.join(", ") || "None recorded",
          account.managed ? (account.active ? "Managed · Active" : "Managed · Suspended") : "Host-managed"
        ]), {stacked:true, emptyMessage:"No project auditor grants are recorded."});
      return records;
    });
    projectCredentials(access, settings, dashboard);

    const risk = panel(container, "Risk policies");
    const sla = settings.remediation_sla;
    description(risk, [
      ["Business risk activations", settings.risk_activations],
      ["Default remediation deadline", sla ? sla.default_days + " days" : "Not configured"],
      ["Owner deadline overrides", sla?.owner_overrides ?? 0]
    ]);
    risk.append(
      element("p", "Optional business risk activations can raise priority based on approved evidence for a specific project, deployed inventory and advisory. The host administrator adds reviewed, expiring activations under business_risk in the deployment profile. An activation can affect which alerts go to existing notification destinations."),
      element("p", "Optional remediation deadlines set the default remediation window and any owner exceptions. The host administrator sets remediation_sla in the deployment profile. This changes the due dates A.S.E. calculates locally."),
      element("p", "Updates to the active profile apply to subsequent API requests and worker batches without a service restart.")
    );
  }

  function asHex(bytes) {
    return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
  }

  function showNewToken(container, token) {
    clearProjectToken();
    const field = element("label", "New API token");
    const value = element("input");
    Object.assign(value, {readOnly: true, autocomplete: "off", spellcheck: false, value: token});
    field.append(value);
    const forget = element("button", "Hide token");
    forget.type = "button";
    clearProjectToken = () => {
      value.value = "";
      container.replaceChildren();
      clearProjectToken = () => {};
    };
    forget.addEventListener("click", () => clearProjectToken());
    container.replaceChildren(field,
      element("p", "Save this token in your credential manager now. A.S.E. retains only its digest."), forget);
    value.select();
  }

  function projectCredentials(container, settings, dashboard) {
    const section = element("section");
    section.append(element("h3", "API tokens"));
    container.append(section);
    const credentials = settings.project_credentials;
    section.append(element("p", "Optional read-only project tokens grant API clients, MCP integrations and automation access to selected projects. Operators issue or revoke managed tokens here. The API applies those changes on subsequent requests without a restart. The browser submits only a digest when creating a token. Clients holding the token can read the authorized project data."));
    if (!credentials?.enabled) {
      section.append(element("p", "Managed project tokens require a protected, writable deployment profile with project API management enabled."));
      return;
    }
    const targets = dashboard.targets ?? [];
    const targetNames = new Map(targets.map(row => [row.id, row.name]));
    const active = element("div"), reveal = element("div"), result = element("p");
    reveal.setAttribute("role", "group");
    result.className = "status";
    result.setAttribute("role", "status");
    result.id = "systemProjectCredentialStatus";
    const save = async change => {
      const updated = await dashboard.postJson("profile", {revision: settings.profile_revision, change});
      settings.profile_revision = updated.revision;
      dashboard.refreshProfile?.(updated);
    };
    function records() {
      active.replaceChildren();
      dashboard.table(active, "Managed project tokens", ["Name", "Projects", "Status", "Action"],
        credentials.accounts.map(account => {
          const action = document.createDocumentFragment();
          if (dashboard.role === "operator") {
            dashboard.button(action, "Revoke credential", async control => {
              if (!window.confirm("Revoke read-only access for " + account.name + "?")) return;
              await save({action: "revoke_project_credential", name: account.name});
              if (!control.isConnected) return;
              credentials.accounts = credentials.accounts.filter(row => row.name !== account.name);
              clearProjectToken();
              result.textContent = "Project credential revoked.";
              result.dataset.tone = "success";
              records();
            });
          }
          return [account.name, account.targets.map(id => targetNames.get(id) || "Project #" + id).join(", "),
            account.active ? "Active" : "Suspended", action];
        }));
    }
    records();
    if (dashboard.role === "operator" && targets.length) {
      const form = element("form");
      form.id = "systemProjectCredentialForm";
      const name = input(form, "Credential name", "name", {required: true, maxLength: 128, autocomplete: "off"});
      const label = element("label", "Allowed projects");
      const allowed = element("select");
      Object.assign(allowed, {name: "targets", multiple: true, required: true, size: Math.min(5, targets.length)});
      for (const project of targets) allowed.add(new Option(project.name, project.id));
      label.append(allowed);
      form.append(label);
      bind(form, result, "Create project credential", async () => {
        clearProjectToken();
        if (!globalThis.crypto?.subtle) throw new Error("Open the dashboard on localhost or HTTPS to generate a credential.");
        const token = "ase-project-" + asHex(crypto.getRandomValues(new Uint8Array(32)));
        const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
        if (!form.isConnected) return;
        const account = {name: name.value.trim(),
          targets: Array.from(allowed.selectedOptions, option => Number(option.value))};
        await save({action: "create_project_credential", ...account, sha256: asHex(new Uint8Array(digest))});
        if (!form.isConnected) return;
        credentials.accounts.push({...account, active: true});
        form.reset();
        records();
        showNewToken(reveal, token);
        result.textContent = "Project credential created.";
        result.dataset.tone = "success";
      }, {
        409: "Refresh the profile and choose an unused credential name.",
        422: "Enter a name and select at most 128 registered projects."
      });
      section.append(form);
    } else if (dashboard.role === "operator") {
      section.append(element("p", "Register a project before creating a project credential."));
    }
    section.append(reveal, result, active);
  }

  const notificationProviders = {
    slack: [
      "Slack messages for urgent advisories, Grype summaries, package reviews and verified remediations.",
      "Provision an incoming webhook for an approved channel as a delivery worker secret. Use a reference beginning with ASE_SLACK_WEBHOOK_.",
      "Messages include the project, changes and recommended action. Grype summaries include severity and dependency-use counts. Individual findings, package coordinates, paths and fixes remain in the authenticated dashboard. Optional evidence links expose record identifiers to channel members."
    ],
    teams: [
      "Adaptive Cards for urgent advisories, package reviews and verified remediations.",
      "Provision an approved Teams Workflows webhook that accepts Adaptive Cards. Reference the worker environment variable and configure the workflow’s exact hostname.",
      "Cards include assessment or remediation context and recorded changes. Finding details can include a finding sample or verified package selectors."
    ],
    webhook: [
      "Structured HTTPS events for urgent advisories, package reviews and verified remediations.",
      "Reference the approved endpoint’s worker environment variable and exact hostname. The worker requires HTTPS on port 443 and blocks redirects.",
      "Events include project and assessment or remediation identifiers and recorded changes. Finding details can include a finding sample or verified package selectors."
    ],
    email: [
      "Email for urgent advisories, package reviews and verified remediations, with one recipient per destination.",
      "Use a verified SMTP relay with mandatory STARTTLS on port 587 or implicit TLS on port 465. Reference the relay username and password in the worker environment.",
      "Email includes project and assessment or remediation identifiers and a summary of recorded changes."
    ]
  };

  const intelligenceProviders = {
    syft: ["Local software inventory collection", "Pin and verify a Syft executable on the worker.", "Inventory collection runs locally. Source acquisition follows the project’s approved source policy."],
    grype: ["Local vulnerability assessments", "Pin and verify a Grype executable and configure its vulnerability catalog cache.", "Assessment runs locally. Authorized catalog renewal contacts the catalog source."],
    "cve-binary-tool": ["Optional binary signature evidence", "Configure the pinned launcher in the worker profile.", "Binary inspection runs locally according to the worker’s execution policy."],
    osv: ["External advisory matching", "Authorize project advisory lookup and approve the selected inventory before a package rematch.", "Approved lookups send package identifiers and versions or advisory identifiers to OSV."]
  };

  function integrationCards(container, title, rows, dashboard) {
    const section = panel(container, title);
    const grid = element("div");
    grid.className = "integration-grid";
    for (const [provider, name, capability, state, configured] of rows) {
      const card = dashboard.pageLink("integrations", {provider}, name, "integration-card");
      const badge = element("span", state);
      badge.className = "badge";
      if (configured) badge.dataset.tone = "healthy";
      card.replaceChildren(element("strong", name), badge, element("span", capability));
      grid.append(dashboard.rememberListReturn(card, dashboard.route, provider));
    }
    section.append(grid);
  }

  function integrationDestinations(list, provider, settings, dashboard) {
    list.replaceChildren();
    dashboard.table(list, "Registered destinations", ["Destination", "Delivery content"],
      settings.destinations.filter(row => row.provider === provider).map(row => [
        dashboard.rememberListReturn(dashboard.pageLink("integrations", {provider, destination:row.name}, row.name),
          dashboard.route, row.name),
        deliveryContent(row)
      ]), {stacked:true, emptyMessage:"No destinations are registered for this provider."});
  }

  function deliveryContent(row) {
    if (row.provider === "slack" && !row.finding_details) return row.dashboard_links ? "Summary and authenticated evidence links" : "Message summary";
    const content = row.finding_details ? "Finding details enabled" : "Standard payload";
    return ["slack", "teams"].includes(row.provider) && row.dashboard_links ? content + " with authenticated evidence links" : content;
  }

  function slackConfiguration(section, list, settings, dashboard) {
    if (dashboard.role !== "operator") return;
    if (!settings.profile_revision) {
      section.append(element("p", "Adding a Slack destination here requires a writable deployment profile. A host administrator can configure Slack in the profile."));
      return;
    }
    const form = element("form");
    form.id = "systemSlackForm";
    const name = input(form, "Destination name", "name", {
      required: true, maxLength: 64, pattern: "[A-Za-z0-9][A-Za-z0-9._\\-]*", placeholder: "security-alerts"
    });
    const reference = input(form, "Webhook environment variable", "endpoint_env", {
      required: true, maxLength: 128, pattern: "ASE_SLACK_WEBHOOK_[A-Z0-9_]*[A-Z0-9][A-Z0-9_]*",
      placeholder: "ASE_SLACK_WEBHOOK_SECURITY", autocomplete: "off", spellcheck: false
    });
    const url = input(form, "Dashboard root URL (optional)", "dashboard_base_url", {type: "url", maxLength: 512,
      placeholder: "https://ase.example.org/"});
    const government = input(form, "Use GovSlack", "government", {type: "checkbox"});
    const disclosure = element("p");
    disclosure.id = "slackTransmission";
    url.setAttribute("aria-describedby", disclosure.id);
    const updateDisclosure = () => {
      disclosure.textContent = url.value.trim() ?
        "Slack will receive the message summary and authenticated evidence links. Confirm that channel members may see project names, severity counts and record identifiers." :
        "Slack will receive the message summary. Enter a dashboard root URL to include authenticated evidence links.";
    };
    updateDisclosure();
    url.addEventListener("input", updateDisclosure);
    form.append(disclosure);
    const result = element("p");
    result.className = "status";
    result.setAttribute("role", "status");
    bind(form, result, "Add Slack destination", async () => {
      const updated = await dashboard.postJson("profile", {
        revision: settings.profile_revision,
        change: {action: "slack", name: name.value.trim(), endpoint_env: reference.value.trim(),
          government: government.checked, include_findings: false, dashboard_base_url: url.value.trim() || null}
      });
      if (!form.isConnected) return;
      settings.profile_revision = updated.revision;
      settings.destinations.push({name: name.value.trim(), provider: "slack", dashboard_links: Boolean(url.value.trim())});
      form.reset();
      updateDisclosure();
      result.replaceChildren("Slack destination added. After the delivery worker has its secret, ",
        dashboard.pageLink("notifications", {}, "set owner routing"), ".");
      result.dataset.tone = "success";
      dashboard.refreshProfile?.(updated);
      integrationDestinations(list, "slack", settings, dashboard);
    }, {
      409: "Refresh the profile and choose an unused destination name.",
      422: "Check the destination name, secret reference, dashboard URL, and profile file permissions."
    });
    section.append(form, result);
  }

  async function integrations(container, settings, dashboard) {
    const params = dashboard.route.params;
    const provider = params.get("provider");
    const destination = params.get("destination");
    if (!provider) {
      integrationCards(container, "Source control", Object.entries(repositories).map(([id, [name]]) =>
        [id, name, "Repository monitoring", "Registration available"]), dashboard);
      integrationCards(container, "Notification providers", Object.entries(notificationProviders).map(([id, [capability]]) => {
        const count = settings.destinations.filter(row => row.provider === id).length;
        return [id, display(id), capability, count ? count + (count === 1 ? " destination" : " destinations") : "Unconfigured", count > 0];
      }), dashboard);
      integrationCards(container, "Security intelligence", Object.entries(intelligenceProviders).map(([id, [capability]]) => {
        const configured = settings.local_providers?.[id];
        const state = id === "osv" ? "Project authorization required" : configured ? "Configured" : "Unconfigured";
        return [id, id === "osv" ? "OSV" : display(id), capability, state, configured];
      }), dashboard);
      dashboard.restoreListReturn(container, dashboard.route);
      return;
    }
    const link = dashboard.pageLink;
    container.append(link("integrations", {}, "Back to integrations", "control-link"));
    if (Object.hasOwn(repositories, provider)) {
      const [name, example] = repositories[provider];
      const section = panel(container, name);
      description(section, [
        ["Capabilities", "Register a repository for source refresh, software inventory and assessment scheduling."],
        ["Configuration", "Project registration available"],
        ["Credentials", "Private repositories require an approved read-only worker credential and exact source scope."],
        ["Data transmission", "Authorized source refresh downloads repository data from the source host. The worker administrator controls recurring remote access."],
        ["Connectivity", "Review the selected project’s monitoring evidence for recorded refreshes."]
      ]);
      section.append(element("p", "Register an HTTPS URL or use a repository path such as " + example + "."));
      section.append(dashboard.role === "operator" ? link("projects", {register:provider}, "Register repository") :
        link("projects", {}, "Browse projects"));
      return;
    }
    if (Object.hasOwn(intelligenceProviders, provider)) {
      const [capability, credentials, outbound] = intelligenceProviders[provider];
      const section = panel(container, provider === "osv" ? "OSV" : display(provider));
      description(section, [
        ["Capabilities", capability],
        ["Configuration", provider === "osv" ? "Authorized per project" : settings.local_providers?.[provider] ? "Configured in the worker profile" : "Unconfigured"],
        ["Prerequisites and setup", credentials],
        ["Data transmission", outbound],
        ["Verification", "Review recorded operational checks and assessment coverage in System Health."]
      ]);
      section.append(link("health", {}, "Review System Health"));
      return;
    }
    if (!Object.hasOwn(notificationProviders, provider)) {
      panel(container, "Integration unavailable").append(element("p", "Choose a supported integration."));
      return;
    }
    const [capability, credentials, outbound] = notificationProviders[provider];
    if (destination) {
      const row = settings.destinations.find(item => item.provider === provider && item.name === destination);
      const section = panel(container, row ? row.name : "Destination unavailable");
      section.append(link("integrations", {provider}, "Back to " + display(provider)));
      if (!row) return;
      const last = element("span", "Looking up recorded acceptance…");
      last.setAttribute("role", "status");
      description(section, [
        ["Provider", display(provider)],
        ["Configuration", "Registered in the deployment profile"],
        ["Delivery content", deliveryContent(row)],
        ["Data transmission", outbound],
        ["Last recorded acceptance", last]
      ]);
      section.append(link("notifications", {destination}, "Review deliveries for this destination"));
      const query = new URLSearchParams({filter:"notification", delivery_state:"delivered", destination});
      try {
        const history = await dashboard.api("portfolio/activity?" + query, {signal:dashboard.signal});
        const accepted = history.rows?.[0];
        if (accepted) {
          last.replaceChildren(link("notifications", {destination, delivery:accepted.id}, dashboard.displayDate(accepted.date)));
        } else {
          last.textContent = "No recorded acceptance";
        }
      } catch {
        last.textContent = "Acceptance history unavailable";
      }
      return;
    }
    const section = panel(container, display(provider));
    description(section, [
      ["Capabilities", capability],
      ["Credentials", credentials],
      ["Data transmission", outbound],
      ["Verification", "Open a registered destination to see its most recent recorded acceptance."]
    ]);
    section.append(element("p", provider === "slack" ?
      "Add the destination after the delivery worker secret is provisioned. Then assign its owner routes in Notifications." :
      "Ask the host administrator to add a named notification destination with provider = " + provider +
      " to the deployment profile, provision the worker secret references and approve delivery for that destination. Then assign its owner routes in Notifications."));
    const list = element("div");
    section.append(list);
    integrationDestinations(list, provider, settings, dashboard);
    if (provider === "slack") slackConfiguration(section, list, settings, dashboard);
    section.append(link("notifications", {}, "Manage owner routes"));
    dashboard.restoreListReturn(container, dashboard.route);
  }

  function notificationHealth(container, health, dashboard) {
    const delivery = health?.operations?.notifications;
    if (!delivery) {
      const summary = panel(container, "Delivery queue");
      const link = element("a", "Check database status");
      link.href = "#health";
      summary.append(element("p", "Delivery state is unavailable."), link);
      return;
    }
    const summary = panel(container, "Delivery queue");
    const packageQueue = delivery.package_behavior;
    const count = state => delivery[state] + (packageQueue?.[state] ?? 0);
    const due = count("due");
    const oldestDue = [delivery.oldest_due_at, packageQueue?.oldest_due_at].filter(Number.isFinite);
    const status = due && delivery.status === "idle" ? "due" : delivery.status;
    description(summary, [
      ["Queue status", dashboard.badge(display(status))], ["Queued", count("pending")],
      ["Retry scheduled", count("retry_wait")], ["Sending", count("leased")],
      ["Accepted by destination", count("delivered")], ["Failed", count("failed")],
      ["Due now", due], ["Oldest due", oldestDue.length ? localTime(Math.min(...oldestDue)) : "No due delivery"]
    ]);
    if (delivery.action || delivery.package_behavior_action) {
      summary.append(element("p", "Review the destination and last outcome below. If work is due, check that the authorized delivery worker is running."));
      dashboard.evidence(summary, "Delivery worker guidance", {
        notifications:delivery.action, package_reviews:delivery.package_behavior_action
      });
    }
  }

  const routeTypes = [
    ["p0", "P0 only"], ["p1", "P0 and P1"], ["grype_summary", "Grype summaries"],
    ["verified_remediation", "Verified remediations"]
  ];
  const deliveryStates = ["pending", "leased", "retry_wait", "delivered", "failed"];
  const deliveryFilterNames = ["q", "target", "destination", "delivery_state", "from", "to", "sort", "page"];

  function notificationRouting(container, dashboard) {
    const profile = dashboard.profile;
    const section = panel(container, "Notification routing");
    section.id = "notificationRoutes";
    if (!profile?.revision) {
      section.append(element("p", dashboard.role === "operator"
        ? "A managed profile is required to edit owner routing."
        : "An operator can configure owner routing."));
      return;
    }
    if (!profile.destinations.length) {
      section.append(element("p", "Register a destination before creating a route."),
        dashboard.pageLink("integrations", {}, "Open Integrations", "control-link"));
      return;
    }
    const projectOwners = new Set(dashboard.targets.map(project => project.owner).filter(Boolean));
    const owners = [...new Set([...projectOwners, ...Object.keys(profile.routes)])].sort();
    if (!owners.length) {
      section.append(element("p", "Assign an owner to a project before creating a route."),
        dashboard.pageLink("projects", {}, "Open Projects", "control-link"));
      return;
    }
    section.append(element("p", "P0 alerts use both priority routes. A destination selected in both receives a single alert. P1 alerts use the P0 and P1 route. Grype summaries are available for Slack destinations."));
    const form = element("form");
    form.id = "routeForm";
    form.className = "notification-route-form";
    const label = element("label", "Project owner");
    const owner = element("select");
    owner.name = "owner";
    for (const name of owners) owner.append(new Option(projectOwners.has(name) ? name : name + " (saved route)", name));
    owner.value = owners.find(name => Object.hasOwn(profile.routes, name)) || owners[0];
    label.append(owner);
    const matrix = element("div");
    const feedback = element("p");
    feedback.className = "status";
    feedback.setAttribute("role", "status");
    const controls = element("div");
    controls.className = "detail-actions";
    const remove = element("button", "Remove route");
    remove.type = "button";
    remove.className = "secondary";
    form.append(label, matrix, controls);
    let currentProfile = profile;
    function showOwner() {
      const route = Object.hasOwn(currentProfile.routes, owner.value) ? currentProfile.routes[owner.value] : null;
      matrix.replaceChildren();
      remove.disabled = !route;
      dashboard.table(matrix, null, ["Destination", ...routeTypes.map(([, label]) => label)],
        currentProfile.destinations.map(destination => [destination, ...routeTypes.map(([kind, text]) => {
          const check = element("input");
          check.type = "checkbox";
          check.name = kind;
          check.value = destination;
          check.checked = route?.[kind]?.includes(destination) ?? false;
          check.disabled = kind === "grype_summary" && !currentProfile.slack_destinations.includes(destination);
          check.setAttribute("aria-label", text + " for " + destination);
          return check;
        })]), {label:"Routing destinations", stacked:true});
    }
    async function save(empty) {
      const selections = new FormData(form);
      const change = {action:"route", owner:owner.value};
      for (const [kind] of routeTypes) change[kind] = empty ? [] : selections.getAll(kind);
      if (!empty && !routeTypes.some(([kind]) => change[kind].length)) {
        feedback.textContent = "Select a destination or remove the existing route.";
        feedback.dataset.tone = "error";
        return;
      }
      const disabled = [...form.elements].map(control => [control, control.disabled]);
      for (const [control] of disabled) control.disabled = true;
      try {
        const saved = await dashboard.postJson("profile", {revision:currentProfile.revision, change});
        if (!form.isConnected) return;
        currentProfile = saved;
        dashboard.refreshProfile(saved);
        feedback.textContent = empty ? "Route removed." : "Profile saved.";
        feedback.dataset.tone = "success";
      } catch (error) {
        if (!form.isConnected) return;
        feedback.textContent = error.status === 409 ? "The profile changed. Refresh the dashboard before saving again." :
          error.status === 422 ? "Check the owner and destination selections against the deployment profile." : error.message;
        feedback.dataset.tone = "error";
      } finally {
        for (const [control, wasDisabled] of disabled) control.disabled = wasDisabled;
        if (feedback.dataset.tone === "success") showOwner();
      }
    }
    owner.addEventListener("change", () => {
      feedback.textContent = "";
      showOwner();
    });
    const submit = element("button", "Save route");
    submit.type = "submit";
    controls.append(submit, remove, dashboard.pageLink("integrations", {}, "Manage destinations", "control-link"));
    form.addEventListener("submit", event => {
      event.preventDefault();
      save(false);
    });
    remove.addEventListener("click", () => {
      if (window.confirm("Remove notification routing for " + owner.value + "?")) save(true);
    });
    showOwner();
    section.append(form, feedback);
  }

  function deliveryFilters(params) {
    return new URLSearchParams([...params].filter(([name, value]) => deliveryFilterNames.includes(name) && value));
  }

  function renderDeliveryHistory(container, settings, report, dashboard) {
    const {route, pageLink} = dashboard;
    const section = panel(container, "Delivery history");
    const form = element("form");
    form.className = "delivery-filters";
    form.setAttribute("role", "search");
    const select = (label, name, choices) => {
      const wrapper = element("label", label);
      const control = element("select");
      control.name = name;
      control.append(...choices.map(([value, title]) => new Option(title, value)));
      control.value = route.params.get(name) || "";
      wrapper.append(control);
      form.append(wrapper);
      return control;
    };
    input(form, "Search deliveries", "q", {type:"search", maxLength:60, value:route.params.get("q") || ""});
    select("Project", "target", [["", "All projects"], ...dashboard.targets.map(project => [project.id, project.name])]);
    const destinations = element("datalist");
    destinations.id = "deliveryDestinations";
    destinations.append(...settings.destinations.map(({name}) => new Option(name)));
    const destination = input(form, "Destination", "destination", {
      maxLength:64, pattern:"[A-Za-z0-9][A-Za-z0-9._\\-]*", value:route.params.get("destination") || ""
    });
    destination.setAttribute("list", destinations.id);
    form.append(destinations);
    select("Outcome", "delivery_state", [["", "All outcomes"], ...deliveryStates.map(state => [state, dashboard.deliveryLabel(state)])]);
    input(form, "From (UTC)", "from", {type:"date", value:route.params.get("from") || ""});
    input(form, "Through (UTC)", "to", {type:"date", value:route.params.get("to") || ""});
    select("Sort by", "sort", [["", "Newest first"], ["oldest", "Oldest first"]]);
    form.append(element("button", "Apply filters"));
    if (deliveryFilters(route.params).size) form.append(pageLink("notifications", {}, "Clear filters", "control-link"));
    form.addEventListener("submit", event => {
      event.preventDefault();
      if (form.elements.from.value && form.elements.to.value && form.elements.from.value > form.elements.to.value) {
        form.elements.to.setCustomValidity("Choose a through date on or after the from date.");
        form.elements.to.reportValidity();
        return;
      }
      location.hash = pageLink("notifications", deliveryFilters(new FormData(form)), "").hash;
    });
    form.elements.to.addEventListener("input", () => form.elements.to.setCustomValidity(""));
    form.elements.from.addEventListener("input", () => form.elements.to.setCustomValidity(""));
    section.append(form);
    const selected = dashboard.targets.find(project => String(project.id) === route.target);
    if (selected && dashboard.role === "operator" && dashboard.profile?.destinations.length) {
      const params = deliveryFilters(route.params);
      params.set("queue", "1");
      section.append(pageLink("notifications", params, "Queue latest assessment for " + selected.name, "control-link"));
    }
    if (report.limited) section.append(element("p", "Delivery history is limited. Narrow the date range or select a project."));
    dashboard.table(section, null, ["Destination", "Project", "Notification", "Outcome", "Recorded"],
      report.rows.map(row => {
        const params = deliveryFilters(route.params);
        params.set("delivery", row.id);
        const link = dashboard.rememberListReturn(pageLink("notifications", params, row.details.subject, "data-row-link"), route, row.id);
        return [link, row.target_name, row.description, dashboard.badge(dashboard.deliveryLabel(row.details.state)), dashboard.displayDate(row.date)];
      }), {label:"Delivery history results", stacked:true, emptyMessage:"No deliveries match these filters."});
    dashboard.portfolioPagination(section, route, report);
    dashboard.restoreListReturn(section, route);
  }

  function renderDeliveryDetail(container, row, dashboard) {
    const {pageLink} = dashboard;
    const {details} = row;
    container.append(pageLink("notifications", deliveryFilters(dashboard.route.params), "Back to delivery history", "back-link"));
    const section = panel(container, row.title);
    section.append(element("p", row.description));
    description(section, [
      ["Outcome", dashboard.badge(dashboard.deliveryLabel(details.state))],
      ["Project", row.target_name], ["Recorded", dashboard.displayDate(row.date)],
      ["Attempts", details.attempts], ["Queued", localTime(details.queued_at)],
      ["Recorded outcome", details.context ? display(details.context) : "No outcome recorded"],
      ...(details.state === "retry_wait" ? [["Next attempt", localTime(details.next_attempt_at)]] : []),
      ...(details.state === "leased" ? [["Sending lease expires", localTime(details.lease_expires_at)]] : [])
    ]);
    const target = row.target_id;
    const links = element("div");
    links.className = "detail-actions";
    if (target) links.append(pageLink("projects", {target}, "Open project", "control-link"));
    if (details.event === "package-delivery") {
      if (details.relation) links.append(pageLink("evidence", {behavior:details.relation}, "Open package review", "control-link"));
      if (details.evidence) links.append(pageLink("evidence", {target, inventory:details.evidence}, "Open affected inventory", "control-link"));
    } else if (details.evidence) {
      links.append(pageLink("evidence", {target, evaluation:details.evidence}, "Open assessment", "control-link"));
    }
    if (target && details.verification && details.relation) {
      links.append(pageLink("remediation", {target, occurrence:details.relation, verification:details.verification},
        "Open verification", "control-link"));
    }
    section.append(links);
  }

  async function notifications(container, dashboard) {
    const {route, signal, pageLink, api} = dashboard;
    const params = deliveryFilters(route.params);
    if (route.params.has("delivery")) {
      const id = route.params.get("delivery");
      if (!/^(package-)?delivery-[1-9]\d*$/.test(id)) {
        container.append(pageLink("notifications", params, "Back to delivery history", "back-link"),
          element("p", "This delivery link is invalid."));
        return;
      }
      const row = await api("portfolio/activity/detail/" + encodeURIComponent(id), {signal, allowMissing:true});
      if (signal.aborted) return;
      if (row) renderDeliveryDetail(container, row, dashboard);
      else container.append(pageLink("notifications", params, "Back to delivery history", "back-link"),
        element("p", "This delivery is unavailable."));
      return;
    }
    if (route.params.has("queue")) {
      container.append(pageLink("notifications", params, "Back to delivery history", "back-link"));
      const section = panel(container, "Latest assessment deliveries");
      const project = dashboard.targets.find(item => String(item.id) === route.target);
      if (project && dashboard.role === "operator") {
        const results = element("div");
        section.append(element("p", project.name), results);
        await dashboard.showNotificationProject(results, route.target, signal);
      } else section.append(element("p", "Choose an accessible project and sign in as an operator to queue an assessment."));
      return;
    }
    params.set("filter", "notification");
    const [settings, health, report] = await Promise.all([
      api("system-integrations", {signal}),
      dashboard.health,
      api("portfolio/activity?" + params, {signal})
    ]);
    if (signal.aborted) return;
    notificationHealth(container, health, dashboard);
    notificationRouting(container, dashboard);
    renderDeliveryHistory(container, settings, report, dashboard);
  }

  function healthLink(href, label) {
    const link = element("a", label);
    link.href = href;
    return link;
  }

  function storageSize(bytes) {
    if (!Number.isFinite(bytes)) return "Unavailable";
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let value = bytes;
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) {
      value /= 1024;
      unit++;
    }
    return value.toLocaleString(undefined, {maximumFractionDigits:1}) + " " + units[unit];
  }

  function elapsedTime(seconds) {
    if (!Number.isFinite(seconds) || seconds < 0) return "Unavailable";
    const [scale, unit] = [[86400, "day"], [3600, "hour"], [60, "minute"], [1, "second"]]
      .find(([scale]) => seconds >= scale) ?? [1, "second"];
    return new Intl.NumberFormat(undefined, {style:"unit", unit, unitDisplay:"long", maximumFractionDigits:1})
      .format(seconds / scale);
  }

  function assessmentStatus(check, dashboard) {
    if (check?.status === "missing" && !check.part_of_health) return dashboard.badge("No saved scan · Unscheduled");
    const state = element("div");
    const freshness = check?.scan_freshness ? "Scan " + dashboard.monitoringLabel(check.scan_freshness).toLowerCase() : null;
    if (check?.status === "current") return dashboard.badge("Current");
    if (check?.coverage === "partial") {
      const badge = dashboard.badge("Partial coverage");
      badge.dataset.tone = "medium";
      state.append(badge);
      if (freshness) state.append(element("p", freshness));
      return state;
    }
    state.append(dashboard.badge(dashboard.monitoringLabel(check?.status)));
    if (freshness && check.scan_freshness !== "current") state.append(element("p", freshness));
    return state;
  }

  function systemHealth(container, health, dashboard, signal) {
    const {operations, database, storage, grype_catalog:catalog, dashboard_process:process} = health;
    const targets = operations?.targets ?? [];
    const notifications = operations?.notifications;
    const scheduled = targets.filter(target => !["unconfigured", "paused"].includes(target.scheduler.status));
    const failed = targets.filter(target => ["failing", "expired_lease", "overdue"].includes(target.scheduler.status));
    const partial = targets.filter(target => Object.values(target.providers).some(check => check.coverage === "partial"));
    const checks = panel(container, "Service checks");
    description(checks, [
      ["Dashboard service", dashboard.badge("Responding")],
      ["Database", display(database.driver)],
      ["Migration ledger", dashboard.badge(display(database.migration_ledger))],
      ["Schema check", Number.isFinite(database.schema_check_millis) ? database.schema_check_millis.toLocaleString(undefined, {maximumFractionDigits:1}) + " ms" : "Unavailable"],
      ["Project monitoring", operations ? display(operations.monitoring_status) : "Unavailable"],
      ["Notification queue", notifications ? dashboard.badge(display(notifications.status)) : "Unavailable"],
      ["Monitoring checked", localTime(operations?.checked_at_unix_seconds)]
    ]);
    if (database.action) checks.append(element("p", database.action), healthLink("#configuration", "Review database configuration"));
    if (failed.length || partial.length) {
      const notice = panel(container, "Monitoring needs review");
      notice.classList.add("health-notice");
      if (failed.length) notice.append(element("p", Intl.NumberFormat().format(failed.length) +
        (failed.length === 1 ? " project has an interrupted, failed, or overdue worker run." : " projects have interrupted, failed, or overdue worker runs.")),
        healthLink("#health?check=schedule", "Review worker runs"));
      if (partial.length) notice.append(element("p", Intl.NumberFormat().format(partial.length) +
        (partial.length === 1 ? " project has partial assessment coverage." : " projects have partial assessment coverage.")),
        healthLink("#health?check=assessment", "Review assessment coverage"));
    }

    const resources = panel(container, "Resource utilization");
    description(resources, [
      ["Dashboard service CPU", Number.isFinite(process.cpu_percent_of_one_core) ?
        (process.cpu_percent_of_one_core / 100).toLocaleString(undefined, {style:"percent", maximumFractionDigits:1}) + " of one core" : "Not measured"],
      ["Dashboard service resident memory", storageSize(process.resident_bytes)],
      ["Local monitoring database", database.driver === "sqlite" ? storageSize(storage.monitoring_database_bytes) : "External database"],
      ["Browser authentication database", storage.browser_database_configured ? storageSize(storage.browser_database_bytes) : "Not configured"],
      ["Active Grype catalog file", storageSize(catalog.bytes)],
      [storage.volume_scope === "monitoring_database" ? "Available space on database volume" : "Available space on profile volume", storageSize(storage.available_volume_bytes)]
    ]);
    resources.append(element("p", "CPU is averaged over dashboard uptime. Memory is a point-in-time reading. Worker and container totals are unavailable. SQLite sizes include local journal files. Storage figures cover the listed files."));

    const providers = panel(container, "Local scanners");
    description(providers, Object.entries(health.local_providers).map(([name, configured]) =>
      [display(name), dashboard.badge(configured ? "Configured" : name === "cve-binary-tool" ? "Optional · unconfigured" : "Unconfigured")]));
    providers.append(element("p", "Project schedules show when a scanner is required. Open the operational report to verify configured executables."),
      healthLink("#configuration", "Review worker permissions"));

    if (operations) {
      const projects = panel(container, "Project monitoring and coverage");
      projects.classList.add("project-health");
      const selected = ["inventory", "schedule", "assessment"].includes(dashboard.check) ? dashboard.check : null;
      const checkStatus = check => dashboard.badge(dashboard.monitoringLabel(check?.status));
      projects.append(element("p", scheduled.length.toLocaleString() + (scheduled.length === 1 ? " scheduled project. " : " scheduled projects. ") +
        "Worker status comes from saved schedule runs. Provider coverage comes from saved scans and assessments."));
      dashboard.table(projects, null, ["Project", "Software inventory", "Schedule", "OSV assessment", "Grype assessment", "Last successful run", "Next steps"],
        operations.targets.map(target => {
          const actions = [
            ["inventory", "Inventory", target.inventory], ["schedule", "Schedule", target.scheduler],
            ["assessment", "OSV", target.providers.OSV], ["assessment", "Grype", target.providers.grype]
          ].filter(([, , check]) => check?.action);
          const grypeScope = target.providers.grype?.tracking_scope;
          const scopeNote = target.providers.grype?.scope_note;
          const review = element("div");
          if (actions.length || scopeNote) {
            const details = element("details");
            details.append(element("summary", actions.length ?
              "Review " + actions.length + (actions.length === 1 ? " action" : " actions") : "Review assessment scope"));
            if (scopeNote) {
              if (selected === "assessment") details.open = true;
              const scope = element("p", scopeNote);
              if (selected === "assessment") scope.className = "selected-check";
              details.append(scope);
              const exclusions = Object.entries(grypeScope?.exclusions || {});
              if (exclusions.length) {
                const list = element("ul");
                const reasons = {
                  indirect_match:"Indirect match",
                  github_actions:"GitHub Actions",
                  go_vulnerability_database:"Go Vulnerability Database",
                  nvd_language_advisory:"NVD language advisory",
                  unsupported_advisory_source:"Other advisory source outside tracking scope"
                };
                for (const [key, count] of exclusions) {
                  list.append(element("li", (reasons[key] || display(key)) + " · " + count.toLocaleString()));
                }
                details.append(list);
              }
              const evidence = element("a", "Review saved scanner matches");
              evidence.href = "#vulnerabilities?" + new URLSearchParams({target:target.id, filter:"provider-match"});
              details.append(evidence);
            }
            for (const [type, title, check] of actions) {
              if (selected === type) details.open = true;
              const item = element("div");
              if (selected === type) item.className = "selected-check";
              item.append(element("p", title + " · " + (check.reason || dashboard.monitoringLabel(check.status))));
              if (check.last_failed_at != null && check.consecutive_failures > 0) {
                item.append(element("p", localTime(check.last_failed_at) + " · " + check.consecutive_failures +
                  (check.consecutive_failures === 1 ? " failed run" : " consecutive failed runs")));
              }
              if (check.completed_at) item.append(element("p", "Last scan · " + dashboard.displayDate(check.completed_at)));
              item.append(element("p", check.action));
              if (type === "assessment") item.append(healthLink("#evidence?" + new URLSearchParams({target:target.id}), "Open assessment evidence"));
              else item.append(healthLink("#projects?" + new URLSearchParams({target:target.id, check:type}),
                "Open " + (type === "schedule" ? "monitoring schedule" : "software inventory")));
              details.append(item);
            }
            review.append(details);
          } else review.append("No action recorded");
          const schedule = element("div");
          schedule.append(checkStatus(target.scheduler));
          if (target.scheduler.next_due_at != null && !["unconfigured", "paused"].includes(target.scheduler.status)) {
            schedule.append(element("p", "Next due · " + localTime(target.scheduler.next_due_at)));
          }
          return [projectLink(target.id, dashboard), checkStatus(target.inventory), schedule,
            assessmentStatus(target.providers.OSV, dashboard), assessmentStatus(target.providers.grype, dashboard),
            target.scheduler.last_succeeded_at == null ? "No success recorded" : localTime(target.scheduler.last_succeeded_at), review];
        }), {label:"Project health", stacked:true, emptyMessage:"No projects are registered."});
      if (selected) {
        projects.tabIndex = -1;
        projects.focus({preventScroll:true});
        projects.scrollIntoView({block:"start"});
      }
    }
    const scannerCatalog = panel(container, "Grype vulnerability catalog");
    description(scannerCatalog, [
      ["Active cache", dashboard.badge(({current:"Current by build date", expired:"Expired", cache_unavailable:"Cache unavailable",
        metadata_unavailable:"Metadata unavailable", invalid_timestamp:"Invalid build date", unconfigured:"Unconfigured"})[catalog.status] || "Unavailable")],
      ["Built", localTime(catalog.built_at)],
      ["Age", catalog.built_at == null ? "Unavailable" : elapsedTime(Date.now() / 1000 - catalog.built_at)],
      ["Expires", localTime(catalog.expires_at)],
      ["Last renewal and next run", "No scheduler record available"]
    ]);
    if (catalog.status === "expired" || catalog.status === "cache_unavailable" || catalog.status === "invalid_timestamp") {
      scannerCatalog.append(element("p", "Check the host-managed renewal job and its logs. Verify the configured cache before rerunning affected scans."));
    } else if (catalog.status === "metadata_unavailable") {
      scannerCatalog.append(element("p", "The catalog build date could not be read. Verify the configured cache on the worker host."));
    } else if (catalog.status === "current") {
      scannerCatalog.append(element("p", "Freshness comes from the configured catalog's build date. The worker verifies catalog integrity when it scans."));
    }
    scannerCatalog.append(healthLink("#integrations", "Review scanner setup"));

    const delivery = panel(container, "Notification delivery");
    if (notifications) {
      description(delivery, [
        ["Advisory deliveries due", notifications.due],
        ["Advisory retries scheduled", notifications.retry_wait],
        ["Expired advisory delivery leases", notifications.expired_leases],
        ["Failed advisory deliveries", notifications.failed]
      ]);
      if (notifications.package_behavior_issues?.length) delivery.append(element("p", "Package review deliveries also need attention."));
    } else delivery.append(element("p", "Queue status is unavailable."));
    delivery.append(healthLink("#notifications", "Review delivery queue"));

    const diagnostics = panel(container, "Diagnostics");
    description(diagnostics, [
      ["Version", health.version], ["Build revision", health.revision ?? "Unavailable"],
      ["Dashboard uptime", elapsedTime(process.uptime_seconds)], ["Backup or restore", "No recovery record available"]
    ]);
    dashboard.evidence(diagnostics, "Full operational report", async () => ({
      ...await dashboard.api("health", {signal}),
      revision:health.revision, dashboard_process:process, storage, grype_catalog:catalog
    }));
  }

  async function render(container, page, dashboard) {
    clearProjectToken();
    const screen = element("div");
    const status = element("p", "Loading system data…");
    status.className = "status";
    status.setAttribute("role", "status");
    screen.append(status);
    container.replaceChildren(screen);
    if (dashboard.role === "project_auditor") {
      status.textContent = "Instance settings require an operator or instance auditor.";
      return;
    }
    try {
      if (page === "notifications") {
        await notifications(screen, dashboard);
        status.remove();
        return;
      }
      const healthPage = page === "health" || page === "system-health";
      const [settings, health] = await Promise.all([
        healthPage ? null : dashboard.api("system-integrations", {signal:dashboard.signal}),
        healthPage ? dashboard.api("health/dashboard", {signal:dashboard.signal}) : null
      ]);
      if (screen.parentElement !== container) return;
      if (page === "configuration") configuration(screen, settings, dashboard);
      if (page === "integrations") await integrations(screen, settings, dashboard);
      if (healthPage) systemHealth(screen, health, dashboard, dashboard.signal);
      status.remove();
    } catch (error) {
      if (screen.parentElement === container && !dashboard.signal?.aborted) {
        status.textContent = error.message;
        status.dataset.tone = "error";
        dashboard.button(screen, "Retry", () => render(container, page, dashboard));
      }
    }
  }

  return {render, repositories, repositorySource, clearProjectToken: () => clearProjectToken()};
})();
