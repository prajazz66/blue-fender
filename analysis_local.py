"""Local incident interpretation and offline policy comparison."""
import json
import http.client
import os
from bluefender import BlueFender

def explain(event, history, use_llm=False):
    features = event.get('features')
    score = event.get('score')
    reasons = event['reasons']
    signals = {r for e in history if abs(e['t']-event['t'])<=600 for r in e['reasons']}
    host = signals.intersection({'endpoint_alert','file_integrity','privilege_change'})
    summary = (f"{features[1]} of {features[0]} responses were rejected across {features[3]} {'path' if features[3]==1 else 'paths'}. "
               if features else "A trusted application or host reported a security event. ")
    if event.get("phase")=="request":
        outcome="Would deny" if event["action"]=="would_deny" else "Stopped"
        summary=f"{outcome} before application dispatch. Policy response HTTP {event['status']}. "
    elif event.get("phase")=="runtime":
        summary={"request_exception":"The request handler or transport raised an exception. ",
                 "server_error":"The app returned a server error. ",
                 "sensitive_success":"A sensitive operation returned a successful response. "}[reasons[0]]
    elif event["action"]=="recovered":
        summary=("The watched file matches its enrolled digest again. " if "file_restored" in reasons
                 else "The source received a completed 2xx response after its cooldown expired. ")
    if score is not None:
        summary += f"Local model distance reached {score:.2f}× the anomaly threshold. "
    if host:
        summary += "Host or privilege evidence is present within ten minutes. "
    if event['action']=='cooldown':
        summary += f"Applied a {event['seconds']}s cooldown."
    recommendation = ("Check endpoint telemetry and verify recent privileged changes." if host else
                      "Check sign-in logs and verify the account owner." if 'access_denials' in reasons else
                      "Compare affected paths with recent releases and edge logs.")
    if event.get("phase")=="request":
        recommendation="Check the applicable policy and trusted authentication context before changing limits."
    elif event.get("phase")=="runtime":
        recommendation="Compare application and deployment logs with the event time."
    elif event["action"]=="recovered":
        recommendation="Verify service health and integrity independently before closing the incident."
    result = dict(summary=summary, recommendation=recommendation, correlated=sorted(signals),
                  confidence="Multiple signals" if len(signals)>1 else "Single signal",
                  engine="Local k-NN + rules" if score is not None else "Local rules")
    if use_llm and os.getenv('BF_OLLAMA_MODEL'):
        facts = dict(features=features,reasons=reasons,score=score,action=event['action'],
                     signals=sorted(signals))
        conn = http.client.HTTPConnection("127.0.0.1",11434,timeout=20)
        try:
            conn.request("POST","/api/generate",json.dumps(dict(model=os.environ['BF_OLLAMA_MODEL'],
                stream=False,options=dict(num_predict=150,temperature=0),
                prompt="As a SOC analyst, summarize only this evidence and recommend one verification. No attribution or commands. "+json.dumps(facts))),
                {"Content-Type":"application/json"})
            response = conn.getresponse()
            if response.status != 200:
                raise ValueError()
            result["advisory"] = str(json.loads(response.read(65536))["response"])[:1200]
        except (OSError,ValueError,KeyError,http.client.HTTPException):
            result["advisory"] = "Local language model unavailable. Showing deterministic analysis."
        finally:
            conn.close()
    return result

def replay(rows, model, threshold):
    def run(limit):
        alerts = []
        blocked = successes = 0
        actors = set()
        guard = BlueFender(None, enforce=True, model=model, clock=lambda:now,
                           burst_limit=limit,sink=alerts.append)
        for now,actor,route,method,status in rows:
            if guard.blocked(actor):
                blocked += 1
                successes += int(200<=status<400)
                actors.add(actor)
            else:
                guard.observe(actor,route,method,status)
        return dict(alerts=len(alerts),cooldowns=sum(a['action']=='cooldown' for a in alerts),
                    affected=len(actors),blocked=blocked,successes=successes)
    return dict(samples=len(rows),current=run(12),candidate=run(threshold),model=bool(model))
