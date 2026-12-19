# Blue Fender operations

## See it working

From the blue-fender directory, run the following command and open http://127.0.0.1:8787/ in a local browser.

```powershell
.\.venv\Scripts\python console.py --demo
```

The simulator uses a temporary SQLite database, a synthetic k-NN baseline, synthetic app responses and simulated endpoint events. It runs the real detection logic and aggregates background traffic and cooldown volumes. It never sends requests to another app. Demo history is disposable. Stop the foreground process with Ctrl+C.

Overview refreshes every two seconds. Each chart bucket covers 1/60 of the selected interval. Hover for exact counts. Requests include blocked traffic. Rejected counts app responses with statuses 401, 403, 404 or 405. Blocked counts requests stopped by the guard. AI evaluations count distance calculations. Multiple incidents can occur for one source. The purple waveform is decorative. Pause freezes the view only.

Select an incident for evidence, response, and source history. Priority is a triage heuristic. Campaigns lists the most recent 100 pseudonymous sources with 30-day summaries and the latest 100 records per source. Shared IP addresses do not identify individuals. For a multi-source path, the detail panel also counts distinct sources with incidents on that path in the preceding day. None of these signals establishes attribution or proves compromise.

## Connect a real app

Use a dedicated local OS account and a private state directory on local disk outside all served directories. Set BF_STATE to the same absolute path for the app, console and local signal collectors. Restrict the directory and backups to operators and service accounts. It includes the persistent pseudonym key, plaintext operational records and SQLite WAL files. Use separate directories per application. Only one detector worker is supported per app.

1. Wrap the ASGI app using integration.protect as shown in README.md. Leave BF_ENFORCE unset during evaluation. Configure BF_BASELINE in both app and console using the same reviewed data. Without it the app uses only rules.
2. Set BF_CAPTURE=1 on the app only when collecting replay data. This adds synchronous per-response writes. BF_COLLECT separately enables aggregate baseline samples. Restart the app after changing configuration.
3. Run the following in a separate operator shell. The example generates a new local console token. Copy it privately into the browser prompt. Never send it in a URL or chat. Use an OS secret manager for managed service deployments.

```powershell
$env:BF_CONSOLE_TOKEN = .\.venv\Scripts\python -c "import secrets;print(secrets.token_urlsafe(36))"
$env:BF_CONSOLE_TOKEN
.\.venv\Scripts\python console.py --port 8788
```

Open http://127.0.0.1:8788/ locally. Real data APIs require the bearer token. Static UI files are public on loopback. Refresh clears the in-memory browser token. Restart with a new token to rotate access. Keep this console on loopback, separate from your application proxy. The console has no endpoint to change enforcement.

4. For Caddy directly facing clients on the same host, the included Caddyfile is a deployment example. Set BF_DOMAIN to the app hostname, bind the app to 127.0.0.1:8000 and configure Uvicorn with --proxy-headers --forwarded-allow-ips=127.0.0.1 --workers 1. Restrict local access to the origin. Validate TLS, proxy trust, source separation, body limits and timeouts in staging. Do not reuse this topology behind another proxy without configuring the full trust chain.
5. Evaluate incidents against known legitimate traffic. Set BF_ENFORCE=1 and restart only after approving the policy. To suspend enforcement set BF_ENFORCE=0 and restart. Durable hold records still expire on their original schedule. Re-enabling early may resume them. A pending 429 includes Retry-After.

## Local analysis and adaptive verification

The evidence summary combines measured k-NN distance, response counts and matching signals within ten minutes. Optional language-model advice is available when an operator opens an incident. Configure BF_OLLAMA_MODEL on the console with an already installed local model and run a trusted local Ollama server on loopback port 11434. Use a local-only model. Only feature counts, ratio, response action and fixed signal codes go to this endpoint. Output is advisory text. It cannot run commands or alter policy. Without an endpoint, the evidence and recommended checks remain available.

After normal authorization and before performing a sensitive operation, use the guard returned by protect. Adapt this example to the identity provider.

```python
if not session.has_recent_mfa and application.step_up_required(request.scope):
    return begin_mfa_challenge()
```

Use server-verified session state. The integration must complete MFA and recheck authorization before the operation. An active review window or a hold in the last ten minutes can request step-up in enforcement mode. The recorded signal represents a request for verification, not completion.

## Local host and endpoint signals

Enroll a verified file once, then run the watcher under supervision. Use one watcher per file. Never automatically enroll an unexpected change.

```powershell
.\.venv\Scripts\python signals.py enroll --file C:\app\settings.json
.\.venv\Scripts\python signals.py watch --file C:\app\settings.json
```

Every 15 seconds the watcher checks file contents and records new unexpected changes or unreadable files under a separate asset ID. It does not quarantine files or infer which client caused a change. Trusted local integrations can invoke signals.py endpoint_alert --client ADDRESS or signals.py privilege_change --client ADDRESS with a verified client address corresponding to the application event. Pass arguments directly without shell interpolation. These signals are for review. No external EDR, identity provider or SIEM is connected by default.

## Replay and limits

Policy lab replays up to 10,000 recent pseudonymous trace rows in memory twice with fresh state. It compares burst thresholds while retaining the rest of the rules. It never contacts the app. The demo adds hypothetical successful responses to the scenario stream to illustrate policy tradeoffs. Real traces omit previously blocked responses. Counts of blocked 2xx/3xx responses estimate disruption and are not labeled false positives.

Metrics and traces are pruned after 24 hours and incidents after 30 days during periodic traffic-driven maintenance. Idle databases can retain older rows until activity resumes. Rotating JSONL logs have independent size limits. Monitor disk space and archive logs according to local requirements. Use SQLite-aware backups and test restoration. No active-active or cross-host synchronization is provided. Recent counters and peer windows reset on restart. Cache eviction can remove active in-memory state. SQLite and JSON logging are synchronous. Persistence failures are logged and the in-memory detector continues with potentially incomplete history. Monitor stderr, database health, response latency and the latest metric timestamp.

Before production rollout, run representative load and failure tests, validate shared-IP behavior, tune on labeled data, confirm rollback and restart recovery, arrange process supervision and complete independent security review. Keep existing edge protection, application authorization, patching and endpoint monitoring in place.

## Framework labels

The topology and incident details recognize ARTEX, HexStrike, Strix, Shannon and PentestGPT. Only incidents carry labels. The leading product token of a User-Agent is treated as an unverified client claim. The raw header is discarded. A trusted server-side integration can set scope["bluefender.framework"] to an exact lowercase product ID before invoking the guard. Never copy untrusted headers into that field. An integration label takes precedence. Neither label affects scoring or enforcement. Missing labels use an unknown-source robot icon, which makes no assertion about AI use. Counts by product are limited to the current incident feed.

Demo profiles label the same synthetic containment exercise. They do not reproduce individual tool behavior or establish attribution accuracy. ARTEX and HexStrike artwork was supplied by the user. Strix uses its [site icon](https://www.strix.ai/icon-dark.png) and Shannon uses its [project banner](https://github.com/KeygraphHQ/shannon/blob/main/assets/github-banner-light.png). PentestGPT uses an original generic icon. Brand assets belong to their respective owners.

## Request policy

Use Python 3.11 or later. The integrated guard returned by protect(app) runs the policy in policy.py. Direct BlueFender construction requires passing policy=Policy() to opt in. All limits below are initial settings for evaluation. Restart to apply changes.

| Environment variable | Default | Effect in enforcement mode |
| --- | ---: | --- |
| BF_ENFORCE | 0 | Set 1 to apply restrictions. Otherwise the guard records hypothetical decisions and calls the app. |
| BF_BURST | 60 | Initial capacity of each client and authenticated subject bucket |
| BF_PER_MINUTE | 240 | Continuous token refill per minute. Exhausted buckets return 429 with Retry-After. |
| BF_QUERY_BYTES | 8192 | Larger raw query strings return 414 |
| BF_HEADER_BYTES | 32768 | Larger aggregate ASGI headers return 431 |
| BF_BODY_BYTES | 0 | Zero preserves streaming. A positive limit up to 8388608 enables full request buffering with HTTP 413 on excess. |
| BF_BODY_SECONDS | 10 | Buffered read deadline in seconds, HTTP 408 |
| BF_BODY_SLOTS | 8 | Maximum simultaneous buffered requests through handler completion. Excess requests receive 503. |

Body buffering is opt-in and applies to all routes. Budget memory for concurrent bodies and copies. Avoid it on streaming services and long-running handlers. Observation mode checks declared lengths only and preserves the original receive stream. The guard measures raw bytes and does not parse payload contents. Use independent server and edge limits. Rate buckets are bounded in memory, can be evicted and reset on restart. Clients sharing a gateway may share a limit. Review legitimate peaks and application requirements before enforcement.

Trusted ASGI middleware outside the guard can set these scope keys after verifying identity and matching an application-defined sensitive operation.

- bluefender.subject is a stable server-verified subject string. When present a second rate limit follows that identity across IPs.
- bluefender.sensitive must be the boolean True for the pre-dispatch MFA policy to apply. The guard then requires a subject and bluefender.recent_mfa set to boolean True. Failure produces 403. The application must arrange the actual MFA flow. A completed 2xx on a marked operation creates an audit signal.
- bluefender.waf accepts the string deny from an in-process trusted security integration. This produces 403 in enforcement mode.

Never map client-provided headers directly to these keys. Keep application authorization mandatory. Use the existing step_up_required hook for additional risk-based decisions inside the application. No remote WAF blocklist, account revocation, system firewall changes or endpoint isolation are performed.

## Optional edge WAF

Caddyfile.waf is an alternative to Caddyfile for Caddy with the Coraza module. The [upstream example](https://github.com/corazawaf/coraza-caddy/blob/main/example/Caddyfile) documents the embedded OWASP CRS directives. Install a reviewed build containing github.com/corazawaf/coraza-caddy/v2 and set BF_DOMAIN to the application hostname. Validate with caddy validate --config Caddyfile.waf --adapter caddyfile before deployment. This template assumes Caddy is directly facing clients and the upstream is a locked-down loopback ASGI service.

The sample uses DetectionOnly. Review WAF log privacy, expected requests, rule exclusions and request limits in staging. Change SecRuleEngine to On only after reviewing detection results. WAF mode is independent of BF_ENFORCE. To roll back, restore DetectionOnly and reload the reviewed configuration. Requests rejected at the edge never reach the middleware. Monitor Caddy separately. The demo injects a simulated deny decision to exercise the ASGI gate. It does not send payloads to a WAF.

## Runtime, response and recovery

The guard records server errors, request exceptions and successful sensitive operations. Exceptions still propagate. No request bodies, exception text or subject strings are included in these events. Repeated identical decisions for the same client, reason and action are grouped over ten seconds. Blocked metrics count each request. Recovery emits a signal on the first completed 2xx after an enforced hold when the state is still available. The file watcher emits a separate event when the monitored digest matches its enrollment again. These checks cannot establish that a host is clean. Review endpoint and application evidence separately.

## Optional campaign index

For applications under one local trust boundary, set BF_CAMPAIGN_DIR to the same private local directory and BF_APP_ID to a distinct application name per app. Use the same settings for that app's console and signals command. Keep individual BF_STATE directories separate. All participants must be trusted with the shared source-hashing key and application names. Enabling, disabling or changing the index changes source identifiers. Plan migration outside active holds. Never use demo data or an untrusted network share.

Campaigns lists participating apps that recorded an incident for a source in the past 24 hours. Correlation covers source addresses only. It never applies another app's decisions. Local state, route keys, buckets and response policies remain independent. Index write errors are logged. A failed read displays a warning. Incident replay still compares historical response policies only. Pre-dispatch checks need separate staging tests.

### Validated limits-only alternative

Caddyfile.limits uses Coraza without the full Core Rule Set. It requests a 1 MiB body limit and an 8192-byte query limit. It defaults to DetectionOnly. This is a size policy and provides no CRS signature coverage. It passed Caddy configuration validation with Caddy 2.11.9 and coraza-caddy 2.7.0 on Windows ARM64. A temporary loopback-only copy using On, an eight-byte query threshold and a dummy responder returned 200 and 414 on opposite sides of the limit. This does not verify body enforcement or production routing. Coraza logs can include IPs and request URIs. Restrict access and retention before enabling.

The full Caddyfile.waf configuration did not validate here. Windows security prevented access to a required CRS data file. Keep protection enabled. Require a complete, verified CRS build and successful validation in the deployment environment before using that template.
