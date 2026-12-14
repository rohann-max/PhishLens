(() => {
  const STORAGE_KEY = "phishlens-theme";
  const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 74;

  const RISK_GUIDANCE = {
    High: "Avoid opening this URL or entering personal information.",
    Medium: "Verify the website and its domain before proceeding.",
    Low: "No major suspicious indicators were detected. However, remain cautious.",
  };

  const RISK_EXPLANATIONS = {
    High: "Multiple high-risk phishing indicators were detected in this URL.",
    Medium: "Some suspicious URL patterns were detected that warrant closer verification.",
    Low: "Few or no suspicious URL patterns were detected by the rule set.",
  };

  const RISK_COLORS = {
    High: "var(--risk-high)",
    Medium: "var(--risk-medium)",
    Low: "var(--risk-low)",
  };

  const htmlEl = document.documentElement;
  const themeToggleBtn = document.getElementById("theme-toggle");
  const themeToggleLabel = document.getElementById("theme-toggle-label");
  const navMenuBtn = document.getElementById("nav-menu-btn");
  const navLinks = document.getElementById("nav-links");

  const scanForm = document.getElementById("scan-form");
  const urlInput = document.getElementById("url-input");
  const analyzeBtn = document.getElementById("analyze-btn");
  const btnText = analyzeBtn.querySelector(".btn-text");
  const formError = document.getElementById("form-error");

  const resultsSection = document.getElementById("results-section");
  const reportUrl = document.getElementById("report-url");
  const verdictCard = document.getElementById("verdict-card");
  const gaugeWrapper = document.getElementById("gauge-wrapper");
  const gaugeProgress = document.getElementById("gauge-progress");
  const riskScoreValue = document.getElementById("risk-score-value");
  const riskScoreAccessible = document.getElementById("risk-score-accessible");
  const riskLevelLabel = document.getElementById("risk-level-label");
  const riskExplanation = document.getElementById("risk-explanation");
  const warningCountText = document.getElementById("warning-count-text");

  const guidanceCard = document.getElementById("guidance-card");
  const guidanceIcon = document.getElementById("guidance-icon");
  const guidanceMessage = document.getElementById("guidance-message");

  const breakdownSummary = document.getElementById("breakdown-summary");
  const warningsList = document.getElementById("warnings-list");

  const technicalDetails = document.getElementById("technical-details");
  const technicalToggleText = document.getElementById("technical-toggle-text");
  const techOriginalLabel = document.getElementById("tech-original-label");
  const techOriginalUrl = document.getElementById("tech-original-url");
  const techRowNormalized = document.getElementById("tech-row-normalized");
  const techNormalizedUrl = document.getElementById("tech-normalized-url");
  const copyButtons = document.querySelectorAll(".copy-btn");

  let isSubmitting = false;

  function syncThemeUI(theme) {
    const nextTheme = theme === "light" ? "dark" : "light";
    themeToggleBtn.setAttribute("aria-label", `Switch to ${nextTheme} theme`);
    themeToggleLabel.textContent = nextTheme === "light" ? "Light" : "Dark";
  }

  function applyTheme(theme, persist) {
    htmlEl.setAttribute("data-theme", theme);
    syncThemeUI(theme);
    if (persist) {
      try {
        localStorage.setItem(STORAGE_KEY, theme);
      } catch (err) {
        // Ignore storage errors when blocked by browser privacy settings
      }
    }
  }

  syncThemeUI(htmlEl.getAttribute("data-theme") || "dark");

  themeToggleBtn.addEventListener("click", () => {
    const current = htmlEl.getAttribute("data-theme") === "light" ? "light" : "dark";
    applyTheme(current === "dark" ? "light" : "dark", true);
  });

  if (navMenuBtn && navLinks) {
    navMenuBtn.addEventListener("click", () => {
      const open = navLinks.classList.toggle("is-open");
      navMenuBtn.setAttribute("aria-expanded", String(open));
    });

    navLinks.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => {
        navLinks.classList.remove("is-open");
        navMenuBtn.setAttribute("aria-expanded", "false");
      });
    });
  }

  if (technicalDetails && technicalToggleText) {
    technicalDetails.addEventListener("toggle", () => {
      technicalToggleText.textContent = technicalDetails.open ? "Hide" : "Show";
    });
  }

  function showError(message) {
    formError.textContent = message;
    formError.hidden = false;
  }

  function clearError() {
    formError.textContent = "";
    formError.hidden = true;
  }

  function setLoading(loading) {
    isSubmitting = loading;
    analyzeBtn.disabled = loading;
    analyzeBtn.classList.toggle("is-loading", loading);
    btnText.textContent = loading ? "Analyzing..." : "Analyze URL";
  }

  function createSvgIcon(kind, cssClass) {
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", "18");
    svg.setAttribute("height", "18");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("aria-hidden", "true");
    if (cssClass) {
      svg.classList.add(...cssClass.split(" "));
    }

    if (kind === "check") {
      const path = document.createElementNS(svgNS, "path");
      path.setAttribute("d", "M20 6L9 17l-5-5");
      svg.appendChild(path);
    } else if (kind === "shield") {
      const path = document.createElementNS(svgNS, "path");
      path.setAttribute("d", "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z");
      svg.appendChild(path);
    } else {
      const path = document.createElementNS(svgNS, "path");
      path.setAttribute(
        "d",
        "M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"
      );
      const line1 = document.createElementNS(svgNS, "line");
      line1.setAttribute("x1", "12");
      line1.setAttribute("y1", "9");
      line1.setAttribute("x2", "12");
      line1.setAttribute("y2", "13");
      const line2 = document.createElementNS(svgNS, "line");
      line2.setAttribute("x1", "12");
      line2.setAttribute("y1", "17");
      line2.setAttribute("x2", "12.01");
      line2.setAttribute("y2", "17");
      svg.appendChild(path);
      svg.appendChild(line1);
      svg.appendChild(line2);
    }

    return svg;
  }

  function appendFindingTextWithChips(container, warningText) {
    const keywordPrefix = "Suspicious keywords in URL: ";
    if (warningText.startsWith(keywordPrefix)) {
      container.appendChild(document.createTextNode(keywordPrefix));
      const tokens = warningText
        .slice(keywordPrefix.length)
        .split(",")
        .map((token) => token.trim())
        .filter(Boolean);

      tokens.forEach((token) => {
        const chip = document.createElement("code");
        chip.className = "token-chip";
        chip.textContent = token;
        container.appendChild(chip);
      });
      return;
    }

    const shortenerMatch = warningText.match(/^(URL uses a known URL shortener )\(([^)]+)\)$/);
    if (shortenerMatch) {
      container.appendChild(document.createTextNode(shortenerMatch[1]));
      const chip = document.createElement("code");
      chip.className = "token-chip";
      chip.textContent = shortenerMatch[2];
      container.appendChild(chip);
      return;
    }

    container.textContent = warningText;
  }

  function renderBreakdown(warnings, riskLevel) {
    warningsList.replaceChildren();
    const count = Array.isArray(warnings) ? warnings.length : 0;
    breakdownSummary.textContent = `${count} warning${count === 1 ? "" : "s"}`;

    if (count === 0) {
      const item = document.createElement("li");
      item.className = "finding-row";
      item.appendChild(createSvgIcon("check", "finding-icon is-clear"));

      const text = document.createElement("span");
      text.className = "finding-text";
      text.textContent = "No suspicious indicators were detected.";
      item.appendChild(text);

      warningsList.appendChild(item);
      return;
    }

    const severityClass = riskLevel === "High" ? "is-high" : "is-alert";
    warnings.forEach((warning, index) => {
      const item = document.createElement("li");
      item.className = "finding-row";

      const indexEl = document.createElement("span");
      indexEl.className = "finding-index";
      indexEl.textContent = String(index + 1).padStart(2, "0");

      const iconEl = createSvgIcon("alert", `finding-icon ${severityClass}`);

      const text = document.createElement("span");
      text.className = "finding-text";
      appendFindingTextWithChips(text, warning);

      item.appendChild(indexEl);
      item.appendChild(iconEl);
      item.appendChild(text);
      warningsList.appendChild(item);
    });
  }

  function renderGauge(score, riskLevel) {
    const clampedScore = Math.max(0, Math.min(100, Number(score) || 0));
    const offset = GAUGE_CIRCUMFERENCE * (1 - clampedScore / 100);

    gaugeWrapper.classList.toggle("is-zero", clampedScore === 0);
    gaugeProgress.style.stroke = RISK_COLORS[riskLevel] || RISK_COLORS.Low;
    gaugeProgress.style.strokeDasharray = String(GAUGE_CIRCUMFERENCE);
    gaugeProgress.style.strokeDashoffset = String(GAUGE_CIRCUMFERENCE);

    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        gaugeProgress.style.strokeDashoffset = String(offset);
      });
    });

    riskScoreValue.textContent = String(clampedScore);
    riskScoreAccessible.textContent = `Risk score: ${clampedScore} out of 100.`;
  }

  function renderResults(data) {
    const level = data.risk_level || "Low";
    const warnings = Array.isArray(data.warnings) ? data.warnings : [];
    const count = warnings.length;
    const original = data.url || "";
    const normalized = data.normalized_url || "";

    resultsSection.hidden = false;

    reportUrl.textContent = original;
    reportUrl.setAttribute("title", original);

    verdictCard.setAttribute("data-level", level);
    riskLevelLabel.textContent = `${level} Risk`;
    riskLevelLabel.setAttribute("data-level", level);
    riskExplanation.textContent = RISK_EXPLANATIONS[level] || "";
    warningCountText.textContent = `${count} indicator${count === 1 ? "" : "s"} detected`;

    guidanceCard.setAttribute("data-level", level);
    guidanceIcon.replaceChildren(
      createSvgIcon(level === "Low" ? "shield" : "alert", "")
    );
    guidanceMessage.textContent = RISK_GUIDANCE[level] || RISK_GUIDANCE.Low;

    renderGauge(data.risk_score, level);
    renderBreakdown(warnings, level);

    techOriginalUrl.textContent = original;
    techNormalizedUrl.textContent = normalized;
    if (original && original === normalized) {
      techOriginalLabel.textContent = "Original & Normalized URL";
      techRowNormalized.hidden = true;
      techNormalizedUrl.textContent = "";
    } else {
      techOriginalLabel.textContent = "Original URL";
      techRowNormalized.hidden = false;
    }

    resultsSection.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function extractErrorMessage(status, body) {
    if (status === 400 && body && typeof body.detail === "string") {
      return body.detail;
    }
    if (status === 422) {
      if (body && Array.isArray(body.detail) && body.detail[0]?.msg) {
        return `Validation error: ${body.detail[0].msg}`;
      }
      return "Please enter a valid URL (maximum 2048 characters).";
    }
    if (status >= 500) {
      return "Server error while analyzing the URL. Please try again later.";
    }
    return "Unable to analyze the submitted URL.";
  }

  scanForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (isSubmitting) {
      return;
    }

    const rawValue = urlInput.value.trim();
    if (!rawValue) {
      showError("Please enter a URL to analyze.");
      urlInput.focus();
      return;
    }

    clearError();
    setLoading(true);

    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ url: rawValue }),
      });

      let payload = null;
      try {
        payload = await response.json();
      } catch (parseErr) {
        payload = null;
      }

          if (!response.ok) {
        resultsSection.hidden = true;
        showError(extractErrorMessage(response.status, payload));
        return;
      }

      renderResults(payload);
    } catch (networkErr) {
      resultsSection.hidden = true;
      showError("Unable to reach the PhishLens backend. Make sure the server is running.");
    } finally {
      setLoading(false);
    }
  });

  copyButtons.forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const targetEl = targetId ? document.getElementById(targetId) : null;
      const value = targetEl ? targetEl.textContent : "";

      if (!value) {
        return;
      }

      const originalLabel = "Copy";
      try {
        if (!navigator.clipboard || !navigator.clipboard.writeText) {
          throw new Error("Clipboard unavailable");
        }
        await navigator.clipboard.writeText(value);
        btn.textContent = "Copied!";
      } catch (err) {
        btn.textContent = "Copy failed";
      }

      setTimeout(() => {
        btn.textContent = originalLabel;
      }, 1500);
    });
  });
})();
