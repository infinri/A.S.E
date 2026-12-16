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
  const labels = {
    sqlite: "SQLite", postgresql: "PostgreSQL", mysql: "MySQL", mariadb: "MariaDB",
    slack: "Slack", teams: "Microsoft Teams", webhook: "HTTPS webhook", email: "Email",
    grype: "Grype", syft: "Syft", "cve-binary-tool": "CVE Binary Tool",
    degraded: "Needs attention", retry_wait: "Waiting to retry", due: "Work due",
    consent_outdated: "Upload approval needs renewal", no_targets: "No projects registered"
  };

  function display(value) {
    if (value == null || value === "") return "—";
    if (Object.hasOwn(labels, value)) return labels[value];
    const text = String(value).replaceAll("_", " ");
    return text[0].toUpperCase() + text.slice(1);
  }

  function localTime(seconds) {
    if (!Number.isFinite(seconds)) return "—";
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
    if (heading) section.append(element("h3", heading));
    container.append(section);
    return section;
  }

  function description(container, fields) {
    const summary = element("dl");
    summary.className = "system-summary";
    for (const [name, value] of fields) {
      const group = element("div");
      const detail = element("dd");
      detail.append(value ?? "—");
      group.append(element("dt", name), detail);
      summary.append(group);
    }
    container.append(summary);
  }

  function projectLink(target, dashboard, title = "Project #" + target) {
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
    const configured = panel(container, "Runtime settings");
    description(configured, [
      ["Version", settings.version],
      ["Database", display(settings.database)],
      ["Profile", settings.profile_revision ? "Loaded from a service profile" : "Built-in defaults"],
      ["Local providers", settings.trusted_local_providers ? "Execution allowed by profile" : "Execution requires worker approval"],
      ["Configured risk policies", settings.risk_activations],
      ["Default remediation deadline", settings.remediation_sla ? settings.remediation_sla.default_days + " days" : "Unconfigured"],
      ["Owner deadline overrides", settings.remediation_sla?.owner_overrides ?? 0]
    ]);
    configured.append(element("p", "Set database, policy and service credentials in the A.S.E. deployment profile. Monitoring schedules are managed per project."));
    projectCredentials(container, settings, dashboard);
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
    const section = panel(container, "API tokens");
    const credentials = settings.project_credentials;
    section.append(element("p", "Issue read-only project tokens for API clients, MCP integrations, and automation. The service administrator manages instance-level tokens and externally provisioned project tokens."));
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

  function repositoryEnrollment(container, dashboard) {
    const section = panel(container, "Repository monitoring");
    section.append(element("p", "Register a GitHub, GitLab, Bitbucket or Azure DevOps repository, then open its project to set a monitoring schedule or import an SBOM."));
    section.append(element("p", "Private access uses an optional read-only worker credential and an exact source scope. The worker administrator supplies these and authorizes recurring remote refresh. Organization discovery and credential rotation are managed from the host."));
    if (dashboard.role !== "operator") return;
    const form = element("form");
    form.id = "systemRepositoryForm";
    const label = element("label", "Provider");
    const provider = element("select");
    provider.name = "provider";
    for (const [key, [title]] of Object.entries(repositories)) provider.add(new Option(title, key));
    label.append(provider);
    form.append(label);
    const repository = input(form, "Repository path", "repository", {
      required: true, maxLength: 1024, placeholder: repositories.github[1], autocomplete: "off"
    });
    provider.addEventListener("change", () => {
      repository.placeholder = repositories[provider.value][1];
    });
    const name = input(form, "Project name (optional)", "name", {maxLength: 128});
    const owner = input(form, "Owner (optional)", "owner", {maxLength: 128});
    const result = element("p");
    result.className = "status";
    result.setAttribute("role", "status");
    bind(form, result, "Register repository", async () => {
      const target = await dashboard.postJson("targets", {
        source: provider.value + ":" + repository.value.trim(),
        name: name.value.trim() || null,
        owner: owner.value.trim() || null
      });
      if (!form.isConnected) return;
      result.replaceChildren("Repository registered. ", projectLink(target.id, dashboard, "Manage monitoring"));
      if (target.source) result.append(" · Worker source scope ", element("code", target.source));
      result.dataset.tone = "success";
      form.reset();
      repository.placeholder = repositories.github[1];
    }, {422: "Enter the repository path for the selected provider."});
    section.append(form, result);
  }

  function destinationsTable(container, settings, dashboard) {
    dashboard.table(container, "Notification destinations", ["Name", "Provider"],
      settings.destinations.map(destination => [destination.name, display(destination.provider)]));
  }

  function slackConfiguration(container, settings, dashboard) {
    const section = panel(container, "Slack");
    section.append(element("p", "The delivery worker reads the webhook URL from a dedicated service secret. Use a reference beginning with ASE_SLACK_WEBHOOK_."));
    if (dashboard.role !== "operator") return;
    if (!settings.profile_revision) {
      section.append(element("p", "Start A.S.E. with a writable deployment profile to add a Slack destination."));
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
    const findings = input(form, "Include finding details", "include_findings", {type: "checkbox"});
    const result = element("p");
    result.className = "status";
    result.setAttribute("role", "status");
    bind(form, result, "Add Slack destination", async () => {
      const updated = await dashboard.postJson("profile", {
        revision: settings.profile_revision,
        change: {action: "slack", name: name.value.trim(), endpoint_env: reference.value.trim(),
          government: government.checked, include_findings: findings.checked, dashboard_base_url: url.value.trim() || null}
      });
      if (!form.isConnected) return;
      settings.profile_revision = updated.revision;
      settings.destinations.push({name: name.value.trim(), provider: "slack"});
      form.reset();
      const link = element("a", "Set owner routing");
      link.href = "#notifications";
      result.replaceChildren("Slack destination added. After the delivery worker has its secret, ", link, ".");
      result.dataset.tone = "success";
      dashboard.refreshProfile?.(updated);
      const list = container.querySelector("#systemIntegrationDestinations");
      if (list) {
        list.replaceChildren();
        destinationsTable(list, settings, dashboard);
      }
    }, {
      409: "Refresh the profile and choose an unused destination name.",
      422: "Check the destination name, secret reference, dashboard URL, and profile file permissions."
    });
    section.append(form, element("p", "Grype summaries with a dashboard link include finding details for recipients."), result);
  }

  function integrations(container, settings, dashboard) {
    repositoryEnrollment(container, dashboard);
    slackConfiguration(container, settings, dashboard);
    const list = panel(container);
    list.id = "systemIntegrationDestinations";
    destinationsTable(list, settings, dashboard);
  }

  function notificationHealth(container, health, dashboard) {
    const delivery = health?.operations?.notifications;
    if (!delivery) {
      panel(container, "Delivery queue").append(element("p", "Delivery state is unavailable. Review System Health for database status."));
      return;
    }
    const summary = panel(container, "Delivery queue");
    description(summary, [
      ["Worker status", display(delivery.status)], ["Pending", delivery.pending],
      ["Retrying", delivery.retry_wait], ["In progress", delivery.leased],
      ["Delivered", delivery.delivered], ["Failed", delivery.failed], ["Due now", delivery.due],
      ["Oldest due", localTime(delivery.oldest_due_at)]
    ]);
    if (delivery.action) summary.append(element("p", delivery.action));
    if (delivery.recent_failures?.length) {
      const failures = panel(container);
      dashboard.table(failures, "Recent delivery failures", ["Destination", "Evaluation", "Outcome"],
        delivery.recent_failures.map(row => [row.destination, "#" + row.evaluation_id, display(row.outcome)]));
    }
    if (delivery.package_behavior_issues?.length) {
      const failures = panel(container);
      dashboard.table(failures, "Package evidence delivery issues", ["Project", "Evidence", "Destination", "Status"],
        delivery.package_behavior_issues.map(row => [
          projectLink(row.target_id, dashboard), "#" + row.evidence_id, row.destination, display(row.state)
        ]));
    }
  }

  function systemHealth(container, health, dashboard) {
    const operations = health.operations;
    const checks = panel(container, "Service checks");
    description(checks, [
      ["Status", health.checks_passed ? "Checks passed" : "Needs attention"],
      ["Database", display(health.database.driver)],
      ["Migrations", display(health.database.migration_ledger)],
      ["Monitoring", display(operations?.monitoring_status)],
      ["Last checked", localTime(operations?.checked_at_unix_seconds)]
    ]);
    if (health.database.action) checks.append(element("p", health.database.action));
    const providers = panel(container);
    dashboard.table(providers, "Local providers", ["Provider", "Status", "Next action"],
      Object.entries(health.local_providers).map(([name, provider]) =>
        [display(name), display(provider.status), provider.action || "—"]));
    if (operations) {
      const projects = panel(container);
      dashboard.table(projects, "Project health", ["Project", "Inventory", "Schedule", "OSV", "Grype", "Last run"],
        operations.targets.map(target => [
          projectLink(target.id, dashboard), display(target.inventory.status), display(target.scheduler.status),
          display(target.providers.OSV?.status), display(target.providers.grype?.status), localTime(target.scheduler.last_succeeded_at)
        ]));
    }
    notificationHealth(container, health, dashboard);
    dashboard.evidence(container, "Full operational report", health);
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
      const healthPage = page === "health" || page === "system-health";
      const needsHealth = healthPage || page === "notifications";
      const [settings, health] = await Promise.all([
        healthPage ? null : dashboard.api("system-integrations"),
        needsHealth ? dashboard.health ?? dashboard.api("health") : null
      ]);
      if (screen.parentElement !== container) return;
      if (page === "configuration") configuration(screen, settings, dashboard);
      if (page === "integrations") integrations(screen, settings, dashboard);
      if (page === "notifications") {
        destinationsTable(panel(screen), settings, dashboard);
        notificationHealth(screen, health, dashboard);
      }
      if (healthPage) systemHealth(screen, health, dashboard);
      status.remove();
    } catch (error) {
      if (screen.parentElement === container) {
        status.textContent = error.message;
        status.dataset.tone = "error";
        dashboard.button(screen, "Retry", () => render(container, page, dashboard));
      }
    }
  }

  return {render, clearProjectToken: () => clearProjectToken()};
})();
