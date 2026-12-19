"""ASGI factory with local rotating incident and optional training logs."""
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import time
from memory import Memory
from policy import Policy
from campaigns import Campaigns
from pathlib import Path

from bluefender import Baseline, BlueFender


def writer(path):
    logger = logging.Logger("bluefender." + path.stem, logging.INFO)
    logger.propagate = False
    logger.addHandler(RotatingFileHandler(path, maxBytes=5_000_000, backupCount=3, encoding="utf-8"))
    return logger


def protect(app):
    directory = Path(os.environ.get("BF_STATE", ".bluefender"))
    directory.mkdir(parents=True, exist_ok=True)
    baseline = os.environ.get("BF_BASELINE")
    model = Baseline.load(baseline) if baseline else None
    memory = Memory(directory)
    memory.set("mode", "Enforcing" if os.getenv("BF_ENFORCE") == "1" else "Observe")
    memory.set("model", "Calibrated" if model else "Rules only")
    incidents = writer(directory / "incidents.jsonl")
    samples = writer(directory / "samples.jsonl") if os.getenv("BF_COLLECT") == "1" else None

    def record(event):
        if event["event"] == "incident":
            guard.telemetry(memory.record, event)
        target = samples if event["event"] == "sample" else incidents
        target.info(json.dumps(event, separators=(",", ":")))

    guard = BlueFender(app, policy=Policy.environment(), campaigns=Campaigns.configured(), model=model, memory=memory, clock=time.time,
                      capture=os.getenv("BF_CAPTURE") == "1", sink=record, collect=samples is not None,
                      enforce=os.getenv("BF_ENFORCE") == "1")

    return guard
