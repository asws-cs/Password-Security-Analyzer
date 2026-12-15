# Technical diagrams

All diagrams are generated from the actual source code. Each is provided in
three forms inside [`docs/diagrams/`](diagrams/):

- `*.mmd` — the editable [Mermaid](https://mermaid.js.org/) source (regenerate at will);
- `*.svg` — a vector export;
- `*.png` — a high-resolution raster export (≈1900–2400 px wide).

GitHub renders the Mermaid blocks below directly. To regenerate the SVG/PNG
exports after editing a `.mmd` file:

```bash
npx -y @mermaid-js/mermaid-cli -i docs/diagrams/system-architecture.mmd \
    -o docs/diagrams/system-architecture.svg -b white
npx -y @mermaid-js/mermaid-cli -i docs/diagrams/system-architecture.mmd \
    -o docs/diagrams/system-architecture.png -b white -s 3
```

> Labels are in English. Diagrams show only verified components; local
> processing and the one external service (Have I Been Pwned) are kept on
> opposite sides of a clear boundary.

---

## 1. System architecture
Source: [`system-architecture.mmd`](diagrams/system-architecture.mmd) ·
[SVG](diagrams/system-architecture.svg) · [PNG](diagrams/system-architecture.png)

```mermaid
flowchart TB
    user["User"]

    subgraph client["Web browser (client)"]
        ui["Arabic RTL interface<br/>index.html / methodology.html<br/>static/css/styles.css + static/js/app.js"]
    end

    subgraph server["Flask application (local server) - create_app()"]
        guards["before_request guards<br/>rate limit, JSON content-type,<br/>same-origin (parsed Origin/Referer),<br/>double-submit CSRF"]
        headers["after_request<br/>strict CSP, security headers,<br/>Cache-Control: no-store, CSRF cookie"]
        web["routes/web.py<br/>GET / , GET /methodology"]
        api["routes/api.py<br/>POST /api/*  (JSON envelope)"]

        subgraph services["services/ (domain logic, no database)"]
            analyzer["analyzer<br/>orchestrates + sanitizes (allowlist)"]
            pattern["pattern_detector"]
            entropy["entropy<br/>theoretical bound vs guesswork"]
            attack["attack_estimator<br/>illustrative time estimates"]
            policy["policy_checker"]
            generator["generator (secrets)"]
            report["report_builder<br/>field-by-field reconstruction"]
            breach["breach_checker<br/>k-anonymity lookup + range cache"]
        end

        data["data/<br/>common_passwords_sample.txt<br/>passphrase_words.txt"]
    end

    subgraph ext["External service (internet, optional)"]
        hibp["Have I Been Pwned<br/>Pwned Passwords range API<br/>receives 5-char SHA-1 prefix only"]
    end

    user --> ui
    ui -->|"POST JSON + X-CSRF-Token"| guards
    guards --> api
    web --> ui
    api --> analyzer
    api --> generator
    api --> report
    api --> breach
    analyzer --> pattern
    analyzer --> entropy
    analyzer --> attack
    analyzer --> policy
    pattern --> data
    policy --> data
    generator --> data
    breach -.->|"HTTPS, prefix only,<br/>explicit request"| hibp
    api --> headers
    headers --> ui
```

---

## 2. Use case diagram
Source: [`use-case-diagram.mmd`](diagrams/use-case-diagram.mmd) ·
[SVG](diagrams/use-case-diagram.svg) · [PNG](diagrams/use-case-diagram.png)

```mermaid
flowchart LR
    user(["User"])
    hibp(["Have I Been Pwned<br/>(external, optional)"])

    subgraph system["Password Security Analyzer"]
        uc1["Analyze password"]
        uc2["View strength score and label"]
        uc3["View theoretical entropy bound"]
        uc4["View estimated guessability"]
        uc5["View estimated guessing times"]
        uc6["Evaluate against a password policy<br/>(length-focused / legacy / custom)"]
        uc7["Check breach exposure<br/>(explicit confirmation)"]
        uc8["Generate a secure password"]
        uc9["Generate a passphrase"]
        uc10["Export a sanitized report"]
        uc11["Read the methodology page"]
    end

    user --- uc1
    user --- uc2
    user --- uc3
    user --- uc4
    user --- uc5
    user --- uc6
    user --- uc7
    user --- uc8
    user --- uc9
    user --- uc10
    user --- uc11
    uc7 -. "sends 5-char hash prefix" .- hibp
```

---

## 3. Data flow diagram — Level 0 (context)
Source: [`data-flow-level-0.mmd`](diagrams/data-flow-level-0.mmd) ·
[SVG](diagrams/data-flow-level-0.svg) · [PNG](diagrams/data-flow-level-0.png)

```mermaid
flowchart LR
    user(["User"])
    hibp(["Have I Been Pwned<br/>Pwned Passwords API"])

    psa["Password Security Analyzer<br/>(process)"]

    user -->|"password + options"| psa
    psa -->|"sanitized assessment<br/>(no password / hash)"| user
    psa -->|"downloadable report<br/>(sanitized)"| user
    psa -.->|"5-char SHA-1 prefix<br/>(only on explicit request)"| hibp
    hibp -.->|"suffix:count list"| psa
```

---

## 4. Data flow diagram — Level 1 (internal processes)
Source: [`data-flow-level-1.mmd`](diagrams/data-flow-level-1.mmd) ·
[SVG](diagrams/data-flow-level-1.svg) · [PNG](diagrams/data-flow-level-1.png)

```mermaid
flowchart TB
    user(["User"])
    hibp(["Have I Been Pwned API"])

    p1["1.0 Validate request<br/>(type, non-empty, length cap,<br/>options, CSRF, same-origin)"]
    p2["2.0 Estimate strength<br/>(zxcvbn, complete input up to 128 chars)"]
    p3["3.0 Detect patterns<br/>(full input; safe categories only)"]
    p4["4.0 Compute theoretical entropy bound<br/>H = L x log2(R)"]
    p5["5.0 Estimate guessability and times<br/>(when estimator available)"]
    p6["6.0 Evaluate policy<br/>(independent of strength)"]
    p7["7.0 Optional breach check<br/>(k-anonymity, explicit)"]
    p8["8.0 Sanitize result (allowlist)"]
    p9["9.0 Build report (reconstruct fields)"]

    user -->|"password + options"| p1
    p1 --> p2
    p1 --> p3
    p1 --> p4
    p2 --> p5
    p1 --> p6
    p1 -.->|"on confirm:true"| p7
    p7 -.->|"prefix"| hibp
    hibp -.->|"suffix:count"| p7
    p2 --> p8
    p3 --> p8
    p4 --> p8
    p5 --> p8
    p6 --> p8
    p7 -.-> p8
    p8 -->|"sanitized result"| user
    p8 --> p9
    p9 -->|"sanitized report"| user
```

---

## 5. Password analysis flowchart
Source: [`password-analysis-flowchart.mmd`](diagrams/password-analysis-flowchart.mmd) ·
[SVG](diagrams/password-analysis-flowchart.svg) · [PNG](diagrams/password-analysis-flowchart.png)

```mermaid
flowchart TB
    start(["POST /api/analyze"]) --> v{"Valid body?<br/>string, non-empty,<br/>length <= cap"}
    v -->|"no"| err["Return 422<br/>invalid_type / empty_password /<br/>password_too_long"]
    v -->|"yes"| est{"zxcvbn available<br/>AND length <= 128?"}

    est -->|"yes"| full["Run estimator on COMPLETE input<br/>score, guesses_log10, match sequence"]
    est -->|"no"| unavail["Guessability UNAVAILABLE<br/>score = null, estimator = unavailable<br/>reason: estimator_missing | input_too_long"]

    full --> pat["Detect patterns on full input<br/>(zxcvbn matches + local detectors)"]
    unavail --> pat

    pat --> ent["Theoretical entropy upper bound<br/>H = L x log2(R)  +  brute-force space R^L"]

    ent --> branch{"Guessability<br/>available?"}
    branch -->|"yes"| times["Estimate guessing times<br/>(4 illustrative scenarios)<br/>guesswork_bits = log2(guesses)"]
    branch -->|"no"| notimes["No attack-time table<br/>availability note explains why"]

    times --> pol["Evaluate policy (independent of strength)"]
    notimes --> pol
    pol --> sug["Build safe suggestions (by code)"]
    sug --> san["Assemble SANITIZED result (allowlist)<br/>drop password-derived references"]
    san --> done(["Return 200 { ok, data }"])
```

---

## 6. Breach-checking sequence diagram
Source: [`breach-checking-sequence.mmd`](diagrams/breach-checking-sequence.mmd) ·
[SVG](diagrams/breach-checking-sequence.svg) · [PNG](diagrams/breach-checking-sequence.png)

```mermaid
sequenceDiagram
    actor U as User in browser
    participant F as Flask /api/breach-check
    participant B as breach_checker
    participant H as Have I Been Pwned range API

    U->>F: POST password with confirm true
    Note over F: HIBP enabled and confirm true,<br/>then validate password
    F->>B: check password
    Note over B: SHA-1 of UTF-8 then uppercase hex,<br/>prefix is first 5 and suffix is last 35
    alt prefix cached and TTL valid
        B-->>B: reuse cached range
    else cache miss
        B->>H: GET /range/ prefix<br/>with Add-Padding true and verify TLS
        alt 200 well-formed body
            H-->>B: list of suffix and count, padded
            Note over B: drop zero-count padding<br/>and parse locally
        else timeout or 4xx or malformed
            H-->>B: no usable body
            Note over B: do NOT cache<br/>and treat as unavailable
        end
    end
    Note over B: compare our suffix locally
    B-->>F: status found or not_found or unavailable, plus count
    F-->>U: status and count with messages,<br/>no hash or prefix or suffix returned
```

> SHA-1 is used **only** because the Pwned Passwords protocol is defined in
> terms of it (`usedforsecurity=False`); it is never used to store a password.

---

## 7. Password generation flowchart
Source: [`password-generation-flowchart.mmd`](diagrams/password-generation-flowchart.mmd) ·
[SVG](diagrams/password-generation-flowchart.svg) · [PNG](diagrams/password-generation-flowchart.png)

```mermaid
flowchart TB
    start(["POST /api/generate/password<br/>or /api/generate/passphrase"]) --> kind{"Password or<br/>passphrase?"}

    kind -->|"password"| pv{"Valid options?<br/>length in [6,256],<br/>>=1 class selected"}
    pv -->|"no"| perr["Return 422 invalid_options"]
    pv -->|"yes"| alpha["Build alphabet from selected classes<br/>(optionally exclude ambiguous chars)"]
    alpha --> draw["Draw length chars with secrets.choice"]
    draw --> req{"Require each<br/>selected class?"}
    req -->|"yes"| reject{"All required<br/>classes present?"}
    reject -->|"no (retry, bounded)"| draw
    reject -->|"yes"| pent["Entropy = log2(number of valid strings)<br/>via inclusion-exclusion"]
    req -->|"no"| pent2["Entropy = L x log2(R)"]
    pent --> pout["Return value + entropy_bits (+ honest note)"]
    pent2 --> pout

    kind -->|"passphrase"| wv{"Valid options?<br/>word_count in [3,20],<br/>separator <= 4 chars"}
    wv -->|"no"| werr["Return 422 invalid_options"]
    wv -->|"yes"| pick["Pick word_count words with secrets.choice<br/>from the eligible word list"]
    pick --> wcap["Optional capitalization; join with separator"]
    wcap --> went["Entropy = words x log2(N)<br/>(N = eligible words; demo list flagged)"]
    went --> pout
    pout --> show(["Display value in UI (never logged/persisted)"])
```

---

## 8. Security and privacy boundaries
Source: [`security-privacy-boundaries.mmd`](diagrams/security-privacy-boundaries.mmd) ·
[SVG](diagrams/security-privacy-boundaries.svg) · [PNG](diagrams/security-privacy-boundaries.png)

```mermaid
flowchart TB
    subgraph browser["Browser boundary (client)"]
        input["Password typed by user"]
        gen["Generated secret (UI only)"]
    end

    subgraph local["Local application boundary (Flask server)"]
        recv["Password received in POST JSON body only<br/>(never in URL, logs, or storage)"]
        proc["Transient analysis<br/>(references dropped promptly;<br/>memory erasure NOT guaranteed)"]
        allow["Sanitized output via allowlist<br/>(no password, token, or hash)"]
        rep["Report reconstructed field by field<br/>(no client free text echoed)"]
        nostore["No database, session, cookie,<br/>or file stores the password"]
    end

    subgraph external["External communication boundary (internet)"]
        prefix["5-char SHA-1 prefix + request metadata<br/>(IP, TLS, User-Agent)"]
        hibp["Have I Been Pwned API"]
    end

    input -->|"POST + CSRF, same-origin, TLS when deployed"| recv
    recv --> proc
    proc --> allow
    allow --> rep
    proc -.->|"explicit breach check only"| prefix
    prefix --> hibp
    allow -->|"sanitized result"| browser
    rep -->|"sanitized report"| browser
    gen -.-> input
```

> No claim of complete anonymity, guaranteed memory erasure, or absolute
> privacy is made. k-anonymity reduces disclosure but is not zero disclosure.
