/* Password Security Analyzer — front-end controller (vanilla JS).
 *
 * Privacy rules enforced here:
 *   - The password is sent ONLY in the JSON body of POST requests.
 *   - It is never placed in the URL/query string, never written to
 *     localStorage/sessionStorage, never logged, and never sent to analytics.
 *   - Generated secrets are kept in a DOM <output> only and cleared on request;
 *     we never claim guaranteed memory erasure.
 *
 * Result-lifecycle correctness (so displayed results, breach status, and the
 * exported report always refer to the SAME input):
 *   - `inputRevision` increments on every input change and on Clear.
 *   - Each request captures the revision it was issued for; a response is
 *     applied only if that revision is still current (stale responses, including
 *     out-of-order ones, are discarded). An AbortController cancels the previous
 *     in-flight analysis, but correctness does not depend on cancellation.
 *   - A breach result is merged into the report only when it belongs to the same
 *     revision as the currently displayed analysis.
 *   - Export/print refuse unless a current, matching analysis exists.
 */
(function () {
  "use strict";

  var CSRF = (document.querySelector('meta[name="csrf-token"]') || {}).content || "";

  // ---- helpers -----------------------------------------------------------
  function $(id) { return document.getElementById(id); }
  function show(el) { if (el) el.classList.remove("is-hidden"); }
  function hide(el) { if (el) el.classList.add("is-hidden"); }
  function clearChildren(el) { while (el && el.firstChild) el.removeChild(el.firstChild); }

  function setStatus(msg, kind) {
    var s = $("status");
    if (!s) return;
    s.textContent = msg || "";
    s.className = "status" + (kind ? " is-" + kind : "");
  }

  function setBtnLoading(btn, on) {
    if (!btn) return;
    if (on) { btn.classList.add("is-loading"); btn.setAttribute("aria-busy", "true"); }
    else { btn.classList.remove("is-loading"); btn.removeAttribute("aria-busy"); }
  }

  function postJSON(path, body, signal) {
    return fetch(path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": CSRF,
        "Accept": "application/json"
      },
      credentials: "same-origin",
      signal: signal,
      body: JSON.stringify(body)
    }).then(function (resp) {
      return resp.json().then(function (data) {
        return { status: resp.status, ok: resp.ok, body: data };
      });
    });
  }

  // ---- lifecycle state (in-memory only; never persisted) -----------------
  // `inputRevision` is the identity of the current analysis CONFIGURATION: it
  // bumps whenever the input value may have changed AND whenever a relevant
  // option (e.g. the policy preset) changes, because either makes a previous
  // result stale. `requestSeq` is a separate monotonic id so that, even for the
  // same inputRevision (e.g. several policy changes in a row), only the newest
  // request's response can be applied — correctness does not rely on aborting.
  var inputRevision = 0;
  var requestSeq = 0;
  var lastAnalysis = null;      // current sanitized analysis result
  var lastAnalysisRevision = -1; // revision the displayed analysis belongs to
  var displayedRevision = -1;   // revision currently rendered in result panels
  var analyzeAbort = null;      // AbortController for the in-flight analyze (optimization)

  // ---- password input controls ------------------------------------------
  var pwInput = $("password");
  var composing = false; // true while an IME composition is in progress

  if (pwInput) {
    pwInput.addEventListener("compositionstart", function () { composing = true; });
    pwInput.addEventListener("compositionend", function () {
      composing = false;
      if (liveOn()) scheduleLive();
    });
  }

  function liveOn() { return !!($("live-feedback") && $("live-feedback").checked); }

  // Invalidate any analysis/breach state that no longer matches the input.
  function invalidateResults() {
    lastAnalysis = null;
    lastAnalysisRevision = -1;
    resetBreach();
  }

  var toggleBtn = $("toggle-visibility");
  if (toggleBtn) {
    toggleBtn.addEventListener("click", function () {
      var showing = pwInput.type === "text";
      pwInput.type = showing ? "password" : "text";
      toggleBtn.setAttribute("aria-pressed", String(!showing));
      toggleBtn.textContent = showing ? "إظهار" : "إخفاء";
      toggleBtn.setAttribute("aria-label", showing ? "إظهار كلمة المرور" : "إخفاء كلمة المرور");
      pwInput.focus();
    });
  }

  var clearBtn = $("clear-input");
  if (clearBtn) {
    clearBtn.addEventListener("click", function () {
      pwInput.value = "";
      updateCharCount();
      inputRevision++;             // any in-flight response becomes stale
      if (analyzeAbort) { try { analyzeAbort.abort(); } catch (e) {} }
      hideResults();
      setStatus("تم مسح الحقل.", "ok");
      pwInput.focus();
    });
  }

  // Debounced live feedback (optional, safe).
  var liveTimer = null;
  function scheduleLive() {
    if (liveTimer) clearTimeout(liveTimer);
    liveTimer = setTimeout(function () {
      if (!composing && pwInput.value) runAnalyze(true);
    }, 400);
  }

  if (pwInput) {
    pwInput.addEventListener("input", function () {
      // The value may have changed: bump the revision and invalidate results so
      // stale analysis/report/breach data cannot be exported or attached.
      inputRevision++;
      invalidateResults();
      if (!pwInput.value) {
        hideResults();            // nothing to show for an empty field
        return;
      }
      if (liveOn() && !composing) {
        scheduleLive();           // a fresh render for the new revision follows
      } else {
        hideResults();            // manual mode: clear stale panels until re-run
      }
    });
  }

  // ---- analyze -----------------------------------------------------------
  var form = $("analyze-form");
  if (form) {
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      runAnalyze(false);
    });
  }

  // Code-point-aware character count (astral code points count as one each).
  var charCountEl = $("char-count");
  function updateCharCount() {
    if (charCountEl && pwInput) charCountEl.textContent = String(Array.from(pwInput.value).length);
  }
  if (pwInput) pwInput.addEventListener("input", updateCharCount);
  updateCharCount();

  function hideResults() {
    ["strength-section", "patterns-section", "entropy-section", "attack-section",
     "policy-section", "breach-section", "suggestions-section", "report-section"]
      .forEach(function (id) { hide($(id)); });
    show($("details-empty"));
    invalidateResults();
    displayedRevision = -1;
  }

  function runAnalyze(isLive) {
    var pw = pwInput ? pwInput.value : "";
    if (!pw) {
      if (!isLive) setStatus("يرجى إدخال كلمة مرور للتحليل.", "error");
      return;
    }
    var rev = inputRevision;
    var seq = ++requestSeq;                 // newest request wins, even at same rev
    if (liveTimer) { clearTimeout(liveTimer); liveTimer = null; }  // no duplicate debounced run
    // The prior result is not "current" until THIS request succeeds. Clearing it
    // now blocks stale export while pending and ensures a failed request cannot
    // leave an older result marked current.
    lastAnalysis = null;
    lastAnalysisRevision = -1;
    if (analyzeAbort) { try { analyzeAbort.abort(); } catch (e) {} }
    analyzeAbort = (typeof AbortController !== "undefined") ? new AbortController() : null;
    if (!isLive) { setStatus("جارٍ التحليل…", "busy"); setBtnLoading($("analyze-btn"), true); }
    var preset = $("policy-preset") ? $("policy-preset").value : "length_focused";
    postJSON("/api/analyze", { password: pw, policy_preset: preset },
             analyzeAbort ? analyzeAbort.signal : undefined)
      .then(function (res) {
        if (seq === requestSeq) setBtnLoading($("analyze-btn"), false);
        if (seq !== requestSeq) return;            // superseded by a newer request
        if (rev !== inputRevision) return;         // input/config changed -> discard
        if (!res.ok || !res.body.ok) {
          // A failed LATEST request must not leave an older result current: we
          // already invalidated lastAnalysis before issuing, so nothing is
          // restored here.
          if (!isLive) setStatus((res.body && res.body.message) || "تعذّر التحليل.", "error");
          return;
        }
        lastAnalysis = res.body.data;
        lastAnalysisRevision = rev;
        displayedRevision = rev;
        renderAnalysis(lastAnalysis);
        setStatus("اكتمل التحليل.", "ok");
      })
      .catch(function (err) {
        if (seq === requestSeq) setBtnLoading($("analyze-btn"), false);
        if (err && err.name === "AbortError") return; // superseded request
        if (seq === requestSeq && rev === inputRevision && !isLive) {
          setStatus("خطأ في الشبكة أثناء التحليل.", "error");
        }
      });
  }

  // ---- rendering ---------------------------------------------------------
  function renderAnalysis(d) {
    hide($("details-empty"));
    renderStrength(d);
    renderPatterns(d);
    renderEntropy(d);
    renderAttack(d);
    renderPolicy(d);
    renderSuggestions(d);
    show($("breach-section"));
    resetBreach();
    show($("report-section"));
  }

  function renderStrength(d) {
    var s = d.strength;
    show($("strength-section"));
    var fill = $("meter-fill");
    var avail = $("strength-availability");
    if (s.available) {
      fill.style.width = s.display_score_100 + "%";
      fill.className = "meter-fill s" + s.score;
      $("strength-label").textContent = s.label_ar + " — " + s.label_en;
      $("strength-score").textContent = "score " + s.score + "/4 · " + s.display_score_100 + "/100";
      hide(avail);
      avail.textContent = "";
    } else {
      fill.style.width = "0%";
      fill.className = "meter-fill";
      $("strength-label").textContent = s.label_ar + " — " + s.label_en;
      $("strength-score").textContent = "—";
      avail.textContent = s.availability_note_ar || "";
      show(avail);
    }
    $("pw-length").textContent = String(d.password_length);
    $("analyzed-length").textContent = s.available ? String(s.analyzed_length) : "—";
    if (s.available) {
      $("guesses-display").textContent = s.guesses_display + "  (log10 " + s.guesses_log10 + ")";
    } else {
      $("guesses-display").textContent = "—";
    }
    $("estimator").textContent = d.estimator;
    $("estimation-scope").textContent = s.estimation_scope_ar || "";
    $("display-note").textContent = s.display_mapping_note_ar;
  }

  function renderPatterns(d) {
    show($("patterns-section"));
    var list = $("patterns-list");
    clearChildren(list);
    if (!d.patterns || d.patterns.length === 0) {
      show($("patterns-empty"));
      return;
    }
    hide($("patterns-empty"));
    d.patterns.forEach(function (p) {
      var li = document.createElement("li");
      var t = document.createElement("div");
      t.className = "f-title";
      t.textContent = p.title_ar + " — " + p.title_en;
      var det = document.createElement("div");
      det.textContent = p.detail_ar;
      var meta = document.createElement("div");
      meta.className = "f-meta";
      meta.setAttribute("dir", "ltr");
      meta.textContent = "source: " + p.source + (p.span_length ? " · span " + p.span_length : "");
      li.appendChild(t); li.appendChild(det); li.appendChild(meta);
      list.appendChild(li);
    });
  }

  function renderEntropy(d) {
    show($("entropy-section"));
    var e = d.entropy;
    $("theo-bits").textContent = e.theoretical_upper_bound_bits;
    $("guesswork-bits").textContent = (e.guesswork_bits === null || e.guesswork_bits === undefined)
      ? "—" : e.guesswork_bits;
    var ul = $("theo-assumptions");
    clearChildren(ul);
    (e.theoretical_assumptions || []).forEach(function (a) {
      var li = document.createElement("li");
      li.textContent = a; // English technical note
      li.setAttribute("dir", "ltr");
      ul.appendChild(li);
    });
    $("guesswork-note").textContent = e.guesswork_note_ar;
  }

  function renderAttack(d) {
    show($("attack-section"));
    $("attack-assumptions").textContent = d.attack_assumptions_ar;
    var note = $("attack-unavailable");
    var wrap = $("attack-table-wrap");
    var body = $("scenario-body");
    clearChildren(body);
    if (!d.attack_available) {
      note.textContent = d.attack_unavailable_note_ar || "";
      show(note);
      hide(wrap);
      return;
    }
    hide(note);
    show(wrap);
    (d.attack_scenarios || []).forEach(function (s) {
      var tr = document.createElement("tr");

      var c1 = document.createElement("td");
      c1.setAttribute("data-label", "السيناريو");
      var strong = document.createElement("div");
      strong.textContent = s.label_ar;
      var expl = document.createElement("div");
      expl.className = "scenario-expl";
      expl.textContent = s.explanation_ar;
      c1.appendChild(strong); c1.appendChild(expl);

      var c2 = document.createElement("td");
      c2.setAttribute("dir", "ltr");
      c2.setAttribute("data-label", "المعدل (تخمين/ث)");
      c2.textContent = formatRate(s.guesses_per_second);

      var c3 = document.createElement("td");
      c3.setAttribute("data-label", "المصدر");
      c3.textContent = s.rate_source === "user_configured" ? "مُخصَّص" : "افتراضي توضيحي";
      c3.className = s.rate_source === "user_configured" ? "src-user" : "src-default";

      var c4 = document.createElement("td");
      c4.setAttribute("data-label", "الزمن المقدَّر");
      c4.textContent = s.human_ar;

      tr.appendChild(c1); tr.appendChild(c2); tr.appendChild(c3); tr.appendChild(c4);
      body.appendChild(tr);
    });
  }

  function formatRate(r) {
    if (r >= 1e9) return (r / 1e9).toFixed(0) + "e9";
    if (r >= 1) return Math.round(r).toLocaleString("en-US");
    return r.toExponential(1);
  }

  function renderPolicy(d) {
    show($("policy-section"));
    var p = d.policy;
    $("policy-note").textContent = p.note_ar;
    var list = $("policy-list");
    clearChildren(list);
    p.checks.forEach(function (c) {
      var li = document.createElement("li");
      li.className = c.passed ? "check-pass" : "check-fail";
      var span = document.createElement("span");
      span.textContent = c.message_ar;
      li.appendChild(span);
      list.appendChild(li);
    });
    var v = $("policy-verdict");
    v.textContent = p.compliant
      ? "النتيجة: مطابقة للسياسة (لا يعني ذلك أنها قوية)."
      : "النتيجة: غير مطابقة للسياسة.";
    v.className = "policy-verdict " + (p.compliant ? "verdict-ok" : "verdict-no");
  }

  function renderSuggestions(d) {
    show($("suggestions-section"));
    var list = $("suggestions-list");
    clearChildren(list);
    (d.suggestions || []).forEach(function (s) {
      var li = document.createElement("li");
      var ar = document.createElement("div");
      ar.textContent = s.text_ar;
      var en = document.createElement("div");
      en.className = "f-meta"; en.setAttribute("dir", "ltr");
      en.textContent = s.text_en;
      li.appendChild(ar); li.appendChild(en);
      list.appendChild(li);
    });
  }

  // The policy preset is part of the analysis CONFIGURATION, so changing it makes
  // the previous result stale. Bump the revision and invalidate immediately, so
  // the old report cannot be exported and a failed new request cannot leave the
  // old result current; then re-analyze for the new configuration.
  if ($("policy-preset")) {
    $("policy-preset").addEventListener("change", function () {
      inputRevision++;
      invalidateResults();
      hide($("report-section"));   // remove export/print until a valid result exists
      if (pwInput && pwInput.value) {
        setStatus("جارٍ إعادة التحليل بالسياسة الجديدة…", "busy");
        runAnalyze(true);
      } else {
        hideResults();
      }
    });
  }

  // ---- breach check ------------------------------------------------------
  function resetBreach() {
    var r = $("breach-result");
    if (r) { r.textContent = ""; r.className = "breach-result"; }
  }

  var breachBtn = $("breach-btn");
  if (breachBtn) {
    breachBtn.addEventListener("click", function () {
      var pw = pwInput ? pwInput.value : "";
      var r = $("breach-result");
      if (!pw) { r.textContent = "أدخل كلمة مرور أولًا."; r.className = "breach-result breach-unavailable"; return; }
      // The breach result must describe the SAME input as the displayed analysis.
      if (!lastAnalysis || lastAnalysisRevision !== inputRevision) {
        r.textContent = "حلّل كلمة المرور الحالية أولًا قبل فحص التسريبات.";
        r.className = "breach-result breach-unavailable";
        return;
      }
      var rev = inputRevision;
      r.textContent = "جارٍ الفحص…"; r.className = "breach-result";
      breachBtn.disabled = true; setBtnLoading(breachBtn, true);
      postJSON("/api/breach-check", { password: pw, confirm: true })
        .then(function (res) {
          breachBtn.disabled = false; setBtnLoading(breachBtn, false);
          // Discard if the input changed, or the displayed analysis is no longer
          // the one this check was issued for.
          if (rev !== inputRevision || rev !== lastAnalysisRevision || !lastAnalysis) {
            return;
          }
          if (!res.ok || !res.body.ok) {
            r.textContent = (res.body && res.body.message) || "تعذّر الفحص.";
            r.className = "breach-result breach-unavailable";
            return;
          }
          var data = res.body.data;
          // Merge into the current analysis so the exported report reflects it.
          lastAnalysis.breach = {
            status: data.status,
            count: data.count,
            message_en: data.message_en,
            message_ar: data.message_ar
          };
          if (data.status === "found") {
            r.textContent = data.message_ar + " (مرّات الظهور: " + data.count.toLocaleString("en-US") + ")";
            r.className = "breach-result breach-found";
          } else if (data.status === "not_found") {
            r.textContent = data.message_ar;
            r.className = "breach-result breach-notfound";
          } else {
            r.textContent = data.message_ar;
            r.className = "breach-result breach-unavailable";
          }
        })
        .catch(function () {
          breachBtn.disabled = false; setBtnLoading(breachBtn, false);
          if (rev === inputRevision) {
            r.textContent = "خطأ في الشبكة أثناء الفحص.";
            r.className = "breach-result breach-unavailable";
          }
        });
    });
  }

  // ---- generators --------------------------------------------------------
  function wireGenOutput() {
    document.querySelectorAll(".gen-reveal").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var out = $(btn.getAttribute("data-target"));
        var masked = out.classList.toggle("is-masked");
        renderSecret(out);
        btn.setAttribute("aria-pressed", String(!masked));
        btn.textContent = masked ? "إظهار" : "إخفاء";
      });
    });
    document.querySelectorAll(".gen-copy").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var out = $(btn.getAttribute("data-target"));
        var text = out.getAttribute("data-value") || "";
        if (!text) return;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(function () {
            btn.textContent = "تم النسخ ✓";
            setTimeout(function () { btn.textContent = "نسخ"; }, 1500);
          }).catch(function () { fallbackCopyNote(btn); });
        } else {
          fallbackCopyNote(btn);
        }
      });
    });
    document.querySelectorAll(".gen-clear").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var box = $(btn.getAttribute("data-target"));
        var out = box.querySelector(".secret");
        if (out) { out.textContent = ""; out.removeAttribute("data-value"); out.removeAttribute("aria-label"); out.classList.add("is-masked"); }
        var note = box.querySelector(".muted");
        if (note) note.textContent = "";
        hide(box);
      });
    });
  }
  function fallbackCopyNote(btn) {
    btn.textContent = "انسخ يدويًا";
    setTimeout(function () { btn.textContent = "نسخ"; }, 2000);
  }
  wireGenOutput();

  // Masking hides the secret from BOTH sighted users and assistive tech: when
  // masked, the element's text is bullets (never the real value) and an
  // aria-label announces it is hidden. The real value lives only in data-value
  // (used by copy) until the user explicitly reveals it. No CSS-blur-only hiding.
  function maskText(value) { return value ? "•".repeat(Math.min(value.length, 64)) : ""; }
  function renderSecret(out) {
    if (!out) return;
    var val = out.getAttribute("data-value") || "";
    if (out.classList.contains("is-masked")) {
      out.textContent = maskText(val);
      if (val) out.setAttribute("aria-label", "قيمة مُولَّدة مخفية — استخدم زر الإظهار لعرضها");
      else out.removeAttribute("aria-label");
    } else {
      out.textContent = val;
      out.removeAttribute("aria-label");
    }
  }
  function setSecret(outId, value, masked) {
    var out = $(outId);
    out.setAttribute("data-value", value);
    if (masked) out.classList.add("is-masked"); else out.classList.remove("is-masked");
    renderSecret(out);
  }

  var genPwBtn = $("gen-password-btn");
  if (genPwBtn) {
    genPwBtn.addEventListener("click", function () {
      var payload = {
        length: parseInt($("gen-length").value, 10) || 16,
        use_lower: $("gen-lower").checked,
        use_upper: $("gen-upper").checked,
        use_digits: $("gen-digits").checked,
        use_symbols: $("gen-symbols").checked,
        exclude_ambiguous: $("gen-exclude").checked,
        require_each_selected_class: $("gen-require").checked
      };
      postJSON("/api/generate/password", payload).then(function (res) {
        var note = $("gen-password-note");
        if (!res.ok || !res.body.ok) { show($("gen-password-output")); setSecret("gen-password-value", "", false); note.textContent = (res.body && res.body.message) || "تعذّر التوليد."; return; }
        var g = res.body.data;
        show($("gen-password-output"));
        setSecret("gen-password-value", g.value, true); // masked by default
        var rev = document.querySelector('.gen-reveal[data-target="gen-password-value"]');
        if (rev) { rev.setAttribute("aria-pressed", "false"); rev.textContent = "إظهار"; }
        note.setAttribute("dir", "ltr");
        note.textContent = "alphabet " + g.alphabet_size + " · entropy ≈ " + g.entropy_bits + " bits";
      }).catch(function () { setStatus("خطأ في الشبكة.", "error"); });
    });
  }

  var genPpBtn = $("gen-passphrase-btn");
  if (genPpBtn) {
    genPpBtn.addEventListener("click", function () {
      var payload = {
        word_count: parseInt($("gen-words").value, 10) || 5,
        separator: $("gen-sep").value || "-",
        capitalize: $("gen-cap").checked
      };
      postJSON("/api/generate/passphrase", payload).then(function (res) {
        var note = $("gen-passphrase-note");
        if (!res.ok || !res.body.ok) { show($("gen-passphrase-output")); setSecret("gen-passphrase-value", "", false); note.textContent = (res.body && res.body.message) || "تعذّر التوليد."; return; }
        var g = res.body.data;
        show($("gen-passphrase-output"));
        setSecret("gen-passphrase-value", g.value, true);
        var rev = document.querySelector('.gen-reveal[data-target="gen-passphrase-value"]');
        if (rev) { rev.setAttribute("aria-pressed", "false"); rev.textContent = "إظهار"; }
        note.setAttribute("dir", "ltr");
        note.textContent = "words " + g.word_count + " · list " + g.eligible_words + " · entropy ≈ " + g.entropy_bits + " bits" + (g.is_demo_list ? " (demo list)" : "");
      }).catch(function () { setStatus("خطأ في الشبكة.", "error"); });
    });
  }

  // ---- report export -----------------------------------------------------
  function reportIsCurrent() {
    return !!lastAnalysis && lastAnalysisRevision === inputRevision;
  }

  var dlBtn = $("download-report");
  if (dlBtn) {
    dlBtn.addEventListener("click", function () {
      if (!reportIsCurrent()) { setStatus("حلّل كلمة المرور الحالية أولًا.", "error"); return; }
      postJSON("/api/report", { analysis: lastAnalysis }).then(function (res) {
        if (!res.ok || !res.body.ok) { setStatus("تعذّر إنشاء التقرير.", "error"); return; }
        var blob = new Blob([JSON.stringify(res.body.data, null, 2)], { type: "application/json" });
        var url = URL.createObjectURL(blob);
        var a = document.createElement("a");
        a.href = url;
        a.download = "password-analysis-report.json";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        setStatus("تم تنزيل التقرير.", "ok");
      }).catch(function () { setStatus("خطأ في الشبكة.", "error"); });
    });
  }

  var printBtn = $("print-report");
  if (printBtn) {
    printBtn.addEventListener("click", function () {
      if (!reportIsCurrent()) { setStatus("حلّل كلمة المرور الحالية أولًا.", "error"); return; }
      postJSON("/api/report", { analysis: lastAnalysis }).then(function (res) {
        if (!res.ok || !res.body.ok) { setStatus("تعذّر إنشاء التقرير.", "error"); return; }
        renderPrint(res.body.data);
        window.print();
      }).catch(function () { setStatus("خطأ في الشبكة.", "error"); });
    });
  }

  function renderPrint(rep) {
    var area = $("print-area");
    clearChildren(area);
    var h = document.createElement("h1");
    h.textContent = "تقرير تحليل كلمة المرور";
    area.appendChild(h);
    var meta = document.createElement("pre");
    meta.setAttribute("dir", "ltr");
    meta.style.whiteSpace = "pre-wrap";
    meta.textContent = JSON.stringify(rep, null, 2);
    area.appendChild(meta);
  }
})();

/* ---------------------------------------------------------------------------
 * Presentational controllers (independent of the analysis lifecycle above):
 * accessible tab/segmented panels for the details card and the generator mode.
 * They only toggle aria-selected / .is-active and roving tabindex; they never
 * touch analysis state, password values, or network requests.
 * ------------------------------------------------------------------------- */
(function () {
  "use strict";

  function wireTablist(tablist) {
    if (!tablist) return;
    var tabs = Array.prototype.slice.call(tablist.querySelectorAll('[role="tab"]'));
    if (!tabs.length) return;

    function panelFor(tab) {
      var id = tab.getAttribute("aria-controls");
      return id ? document.getElementById(id) : null;
    }

    function activate(tab, focus) {
      tabs.forEach(function (t) {
        var selected = t === tab;
        t.setAttribute("aria-selected", String(selected));
        t.tabIndex = selected ? 0 : -1;
        var panel = panelFor(t);
        if (panel) panel.classList.toggle("is-active", selected);
      });
      if (focus) tab.focus();
    }

    tabs.forEach(function (tab, i) {
      tab.addEventListener("click", function () { activate(tab, false); });
      tab.addEventListener("keydown", function (e) {
        var rtl = (document.documentElement.getAttribute("dir") === "rtl");
        var next = rtl ? "ArrowLeft" : "ArrowRight";
        var prev = rtl ? "ArrowRight" : "ArrowLeft";
        var idx = null;
        if (e.key === next) idx = (i + 1) % tabs.length;
        else if (e.key === prev) idx = (i - 1 + tabs.length) % tabs.length;
        else if (e.key === "Home") idx = 0;
        else if (e.key === "End") idx = tabs.length - 1;
        if (idx !== null) { e.preventDefault(); activate(tabs[idx], true); }
      });
      // Normalize initial roving tabindex from the HTML's aria-selected.
      tab.tabIndex = tab.getAttribute("aria-selected") === "true" ? 0 : -1;
    });
  }

  // Details tabs + generator mode segmented control.
  document.querySelectorAll('[role="tablist"]').forEach(wireTablist);
})();
