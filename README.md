![Blue Fender — HTTP defense for Python ASGI applications](docs/images/banner.svg)

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#investigate-an-incident">Investigate</a> ·
  <a href="#policy-lab">Policy lab</a> ·
  <a href="#connect-an-application">Integration</a> ·
  <a href="OPERATIONS.md">Operations</a>
</p>

# Blue Fender

Blue Fender watches HTTP activity in a Python web app, flags unusual patterns and can temporarily restrict a source while other clients continue working. Its local console shows **what triggered a decision, which requests were stopped and when access returned**.

**Single host** · **One ASGI worker per app** · **Local machine learning** · **Observation by default**

![Simulation showing a blocked source, an unaffected client and the cooldown timer](docs/images/overview.jpg)

*The red path stops at the middleware. The control client still receives HTTP 200. This screenshot shows a synthetic exercise with the ARTEX profile selected.*

> [!IMPORTANT]
> Blue Fender is a defensive prototype. The demo uses an isolated app, synthetic traffic and a synthetic model baseline. No live target or API key is needed. Validate your own traffic and proxy configuration before enabling enforcement.

## Quick start

Use Python 3.13 for the tested setup. The middleware uses Python 3.11+ APIs. The console needs no Node build step.

```sh
git clone https://github.com/prajazz66/blue-fender.git
cd blue-fender
python -m venv .venv
```

**Windows PowerShell**

```powershell
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python console.py --demo
```

**macOS or Linux**

```sh
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python console.py --demo
```

Open **[127.0.0.1:8787](http://127.0.0.1:8787/)**. Stop the console with **Ctrl+C**. The temporary demo database is disposable.

### Try the 40-second drill

1. Choose a profile in **Overview** and select **Run drill**. Each profile labels the same defensive exercise.
2. Watch the WAF and MFA gates return **403** to synthetic decisions. The simulator then feeds rejected response records to the detector.
3. Look for **429** on the restricted source and **200** on the control client. These checks call the middleware in memory.
4. Watch for a completed **200** after the cooldown. Select the shield to inspect the decision history.

The console refreshes every two seconds. **Pause** freezes the display while the guard continues operating. The topology shows the decision process.

## Architecture

```mermaid
flowchart TD
    C([HTTP client]) --> W[Optional Caddy and Coraza]
    W --> P{Request policy}
    P -->|Deny in enforcement mode| B[Return HTTP error]
    P -->|Admit| A[ASGI application]
    A --> R[Observe responses and runtime signals]
    R --> F[Rolling source and path history]
    F --> D{Rules and optional local k-NN}
    D -->|Review| I[(SQLite incidents)]
    D -->|Contain| H[Temporary source cooldown]
    H -->|Subsequent requests| P
    H --> I
    S[File watcher and trusted signals] --> I
    I --> U[Local SOC console]
    U --> L[Optional Ollama advice]
    classDef blue fill:#143978,stroke:#66aaff,color:#fff
    classDef green fill:#105044,stroke:#4ee4ba,color:#fff
    classDef red fill:#592137,stroke:#ff7894,color:#fff
    class P,D,U blue
    class A,R green
    class H,B red
```

| Layer | What happens | Code |
| --- | --- | --- |
| Before dispatch | Check holds, source and identity budgets, request sizes, trusted WAF decisions and MFA context. | [Policy](policy.py) |
| During execution | Record server errors, exceptions and successful operations marked sensitive. | [Middleware](bluefender.py) |
| After a response | Combine recent activity, one-hour history and optional novelty scores. Record a review or a temporary hold. | [Detection](bluefender.py) |
| Across restarts | Persist incidents and recent enforced cooldowns. Short rolling windows and rate buckets reset. | [Storage](memory.py) |
| Across apps | Optionally correlate pseudonymous sources on the same host. Each app retains its own enforcement policy. | [Campaigns](campaigns.py) |
| During investigation | Inspect evidence, retrieve source history and compare response policies offline. | [Console](console.py) · [Analysis](analysis_local.py) |

**Timing matters.** A pre-dispatch refusal stops the current request before the handler runs. A cooldown triggered by a response affects later requests. It cannot reverse an operation the app already performed.

## Investigate an incident

<p align="center"><img src="docs/images/incident.jpg" width="570" alt="Incident details showing 12 rejected paths, a model distance ratio and a 30-second cooldown"></p>

In this drill, all 12 observed responses were rejected across 12 distinct paths. The burst rule qualified for containment. The model also measured a distance **2.09 times its threshold**. That ratio describes novelty. It is not a probability of compromise. A broken release can produce similar signals, so compare the timing with deployments and edge logs before escalating.

### What a framework label means

The topology recognizes labels for ARTEX, HexStrike, Strix, Shannon and PentestGPT. An unknown source gets a generic robot icon. An icon alone says nothing about whether AI was involved.

- **Simulation** means the operator selected the label for a local drill.
- **Self-reported** means the client supplied a recognizable product name. A client can misrepresent its identity.
- **Integration label** means trusted server-side code supplied the name.
- **Unattributed** means the source has no recognized label.

Labels never trigger a block. See [attribution logic](attribution.py) and [artwork credits](OPERATIONS.md#framework-labels).

## Policy lab

![Two burst thresholds replayed against the same synthetic response history](docs/images/replay.jpg)

In this run, changing the threshold from 12 to 16 reduced simulated cooldowns from 97 to 38. The number of successful responses that would have been blocked also fell. Neither figure says how many attacks were missed.

```mermaid
flowchart LR
    T[(Captured responses)] --> A[Default policy]
    T --> B[Candidate policy]
    A --> C[Compare alerts, holds and affected responses]
    B --> C
    C --> D[Operator review]
```

The lab reads up to 10,000 response traces from the last 24 hours. It never changes live settings. It cannot reconstruct requests already blocked or evaluate pre-dispatch policies. Capture is opt-in for real apps.

## Connect an application

Create `entry.py` beside the project modules. Replace the example import with your ASGI application.

```python
from myapp import app
from integration import protect

application = protect(app)
```

With the virtual environment activated, start one worker for a direct local connection.

```sh
python -m uvicorn entry:application --host 127.0.0.1 --port 8000 --workers 1 --no-proxy-headers --no-access-log
```

In a second shell, use the same private `BF_STATE` directory and a random `BF_CONSOLE_TOKEN` of at least 32 bytes. Run `python console.py --port 8788` and open [the private console](http://127.0.0.1:8788/). See [Operations](OPERATIONS.md) for token generation, proxy trust, identity integration, file monitoring and retention.

### Calibrate and roll out

1. Start in observation mode. Verify scope.client contains the correct remote address. For proxied deployments configure trusted proxy addresses at the server and restrict direct access to the origin. Never trust arbitrary forwarded headers. A shared proxy address could cause a site-wide cooldown. When client metadata is missing, source limits and response profiling are unavailable. Size, WAF and sensitive-operation checks still run.
2. Store BF_STATE outside the web root in an access-controlled directory. Default is .bluefender in the working directory. JSONL files rotate at 5 MB with three backups each. Forward incidents.jsonl to your monitoring system. Check log delivery and disk space. Actor and path identifiers are keyed hashes. Keep the SQLite state private. Query strings, headers and bodies are excluded from these logs. Check other server logs separately.
3. Optional collection records a feature row on the first response per source and at most once per ten seconds thereafter. Select 500 to 10000 representative, reviewed benign lines from samples.jsonl in chronological order. Save as UTF-8 without BOM in a separate reviewed.jsonl. Exclude suspected incidents and avoid overrepresenting quiet periods. Never train directly on a live log.
4. Set BF_COLLECT to 0 and BF_BASELINE to the absolute path of reviewed.jsonl. Restart. Without a baseline only rules operate. Invalid training data can prevent startup. Check the model_enabled field and validate decisions against a separate time period including busy hours, failed sign-ins and deployments.
5. Review would_cooldown events, especially shared networks, broken links and expired sessions. Only after validating in staging, set BF_ENFORCE to 1 and restart to enforce. To roll back, set it to 0 and restart. Recent windows reset on restart. The integrated guard restores recent cooldowns and strikes from SQLite. Environment flags must be set for the serving process.

## Detection and response

The integrated guard also applies pre-dispatch policy checks. See [policy defaults and rollout](OPERATIONS.md#request-policy). They are separate from the response rules below.

The five features in order are responses, rejected responses (401/403/404/405), access denials (401/403), distinct rejected paths and distinct HTTP methods over the last minute, capped at the most recent 128 responses. The local model compares log-scaled features with the fifth nearest reviewed neighbor after standardization. The last fifth of samples calibrates a 99th percentile distance threshold with a floor of 2. This percentile is not a measured false-positive rate. Model evaluation begins at four rejections and can be throttled between alerts.

| Evidence | Decision |
| --- | --- |
| At least five sources rejected on one path in ten minutes | Review only on this evidence |
| At least ten access denials, or unusual model score | Review unless a containment rule applies |
| At least 25 rejections across 20 paths spanning five minutes within an hour | Review. Eligible for containment with an unusual score and at least six recent rejections accounting for 70% or more of responses |
| At least 12 recent rejections across eight paths and at least 70% rejected | Containment |
| At least 20 recent access denials and at least 80% denied | Containment |

The short window resets on containment. In either mode the detector ignores new evidence from that source during the simulated or real cooldown. Repeated decisions within an hour increase cooldowns from 30 to 60, 120 and then 240 seconds. Enforced cooldowns return HTTP 429 with Retry-After for subsequent HTTP requests across the app. In-flight requests and the triggering response are unaffected. Review alerts are throttled per source. Peer counts cap at 64 and hourly history at 128 failures per source. Least recently used entries expire under capacity pressure at 4096 actors and 4096 rejected paths.

## Investigation and design rationale

[CERT-EU's ARTEX advisory](https://cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex) describes autonomous workers pursuing a common objective across many steps. A useful defensive hypothesis is that the same activity can leave both short-lived clusters of rejections and slower patterns across routes. Blue Fender retains the longer history after a short cooldown. Shared path evidence raises visibility without applying collective penalties. A broken front-end release can also produce this pattern.

For sustained incidents, correlate timestamps with application authorization decisions, deployment changes, WAF events, privileged account changes and endpoint alerts. Check for successful sensitive operations and unexpected server-side changes. Preserve evidence and follow your incident response process if compromise is suspected. A quieter log after a cooldown does not establish recovery.

This prototype misses activity that appears successful, non-HTTP traffic, WebSockets and host-level changes. Source rotation, shared IPs and cache eviction can reduce reliability. Synchronous logging and scoring require load testing. Keep patching, server-side authorization, MFA, endpoint monitoring and edge controls in place. See [OWASP guidance on automated abuse](https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet.html).

## Edge configuration

| File | Scope |
| --- | --- |
| [Caddyfile](Caddyfile) | Same-host reverse proxy example |
| [Caddyfile.limits](Caddyfile.limits) | Coraza size controls. Configuration validated locally. Defaults to detection only. |
| [Caddyfile.waf](Caddyfile.waf) | Optional OWASP Core Rule Set template. Windows security blocked a required data file during local validation. Full CRS coverage remains unverified. |

## Verify a checkout

Run the tests from the repository root with the virtual environment activated.

```sh
python -m unittest -v
```

The tests cover request admission, streamed body limits, timeouts, attribution, isolation between clients and apps, recovery, file integrity, console authentication and the simulated drill. Use `node --check web/app.js` for an optional JavaScript syntax check.

For production planning, review [request limits](OPERATIONS.md#request-policy), [local AI and MFA](OPERATIONS.md#local-analysis-and-adaptive-verification) and [cross-app correlation](OPERATIONS.md#optional-campaign-index). The optional Ollama connector supplies advisory text only. It cannot change policy or execute commands.
