(() => {
      const navToggle = document.querySelector(".nav-toggle");
      const nav = document.getElementById("site-navigation");
      const setNav = (open) => {
        navToggle.setAttribute("aria-expanded", String(open));
        navToggle.setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
        nav.classList.toggle("is-open", open);
        document.body.classList.toggle("nav-open", open);
      };
      navToggle.addEventListener("click", () => setNav(navToggle.getAttribute("aria-expanded") !== "true"));
      nav.querySelectorAll("a").forEach((link) => link.addEventListener("click", () => setNav(false)));
      window.addEventListener("keydown", (event) => { if (event.key === "Escape") setNav(false); });
      window.addEventListener("resize", () => { if (window.innerWidth > 760) setNav(false); }, { passive: true });

      const tabs = [...document.querySelectorAll("[data-screen]")];
      const panels = [...document.querySelectorAll("[data-panel]")];
      const title = document.getElementById("console-title");
      const context = document.getElementById("screen-context");
      const link = document.getElementById("screen-link");
      const navPrimary = document.getElementById("console-nav-primary");
      const navSecondary = document.getElementById("console-nav-secondary");
      const views = {
        registry: { title: "System register", context: "Sample view · model register", href: "/workspace/?view=inventory", primary: "System register", secondary: "Assessments" },
        assessment: { title: "Assessment record", context: "Sample view · risk assessment", href: "/workspace/?view=assessment", primary: "Assessments", secondary: "System register" },
        audit: { title: "Audit trail", context: "Sample view · recorded events", href: "/workspace/?view=audit", primary: "Audit trail", secondary: "Reports" }
      };
      const localStaticPreview = (location.hostname === "localhost" || location.hostname === "127.0.0.1")
        && location.port === "4175";
      const workspaceUrl = localStaticPreview ? "http://127.0.0.1:4174/" : "/workspace/";
      document.querySelectorAll('a[href="/workspace/"]').forEach((anchor) => { anchor.href = workspaceUrl; });
      const previewScreenLink = (view) => `${workspaceUrl}?view=${view}`;
      const capabilityLinks = document.querySelectorAll(".capability a");
      if (capabilityLinks[0]) capabilityLinks[0].href = previewScreenLink("inventory");
      if (capabilityLinks[1]) capabilityLinks[1].href = previewScreenLink("assessment");
      if (capabilityLinks[3]) capabilityLinks[3].href = previewScreenLink("guardrails");
      const contactForm = document.getElementById("contact-form");
      contactForm?.addEventListener("submit", async (event) => {
        event.preventDefault();
        const status = document.getElementById("contact-status");
        const submit = contactForm.querySelector('button[type="submit"]');
        status.textContent = "Sending your request…";
        status.classList.remove("is-error");
        submit.disabled = true;
        const values = Object.fromEntries(new FormData(contactForm).entries());
        values.consent = contactForm.elements.consent.checked;
        const apiBase = localStaticPreview ? "http://127.0.0.1:8000/api/v1" : "/api/v1";
        try {
          const response = await fetch(`${apiBase}/leads`, {
            method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(values)
          });
          const data = await response.json().catch(() => ({}));
          if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
          contactForm.reset();
          status.textContent = data.team_notified
            ? "Your request is in. The team has been notified."
            : "Your request is saved. Email follow-up needs mail delivery to be configured.";
        } catch (error) {
          status.textContent = error.message;
          status.classList.add("is-error");
        } finally {
          submit.disabled = false;
        }
      });
      const activateTab = (tab, moveFocus = false) => {
        const view = views[tab.dataset.screen];
        tabs.forEach((item) => {
          const selected = item === tab;
          item.setAttribute("aria-selected", String(selected));
          item.tabIndex = selected ? 0 : -1;
        });
        panels.forEach((panel) => { panel.hidden = panel.dataset.panel !== tab.dataset.screen; });
        title.textContent = view.title;
        context.textContent = view.context;
        link.href = view.href;
        navPrimary.textContent = view.primary;
        navSecondary.textContent = view.secondary;
        if (moveFocus) tab.focus();
      };
      tabs.forEach((tab, index) => {
        tab.addEventListener("click", () => activateTab(tab));
        tab.addEventListener("keydown", (event) => {
          let next = index;
          if (event.key === "ArrowRight" || event.key === "ArrowDown") next = (index + 1) % tabs.length;
          else if (event.key === "ArrowLeft" || event.key === "ArrowUp") next = (index + tabs.length - 1) % tabs.length;
          else if (event.key === "Home") next = 0;
          else if (event.key === "End") next = tabs.length - 1;
          else return;
          event.preventDefault();
          activateTab(tabs[next], true);
        });
      });

      const map = document.getElementById("journey-map");
      const rail = map.querySelector(".journey-rail");
      const fill = document.getElementById("journey-fill");
      const runner = document.getElementById("journey-runner");
      const steps = [...map.querySelectorAll("[data-journey-step]")];
      let frame = 0;
      const clamp = (n, min, max) => Math.min(max, Math.max(min, n));
      const updateJourney = () => {
        frame = 0;
        const railRect = rail.getBoundingClientRect();
        const first = steps[0].querySelector(".journey-index").getBoundingClientRect();
        const last = steps[steps.length - 1].querySelector(".journey-index").getBoundingClientRect();
        const firstDocY = first.top + window.scrollY + first.height / 2;
        const lastDocY = last.top + window.scrollY + last.height / 2;
        const focusY = window.scrollY + window.innerHeight * .57;
        const progress = clamp((focusY - firstDocY) / Math.max(1, lastDocY - firstDocY), 0, 1);
        const start = first.top + first.height / 2 - railRect.top;
        const end = last.top + last.height / 2 - railRect.top;
        const y = start + (end - start) * progress;
        fill.style.height = String(Math.max(0, y)) + "px";
        runner.style.top = String(y) + "px";
        const active = Math.min(steps.length - 1, Math.round(progress * (steps.length - 1)));
        steps.forEach((step, index) => {
          step.classList.toggle("is-current", index === active);
          if (index === active) step.setAttribute("aria-current", "step");
          else step.removeAttribute("aria-current");
        });
      };
      const requestJourneyUpdate = () => { if (!frame) frame = window.requestAnimationFrame(updateJourney); };
      window.addEventListener("scroll", requestJourneyUpdate, { passive: true });
      window.addEventListener("resize", requestJourneyUpdate, { passive: true });
      requestJourneyUpdate();
    })();
