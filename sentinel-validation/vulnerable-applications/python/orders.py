"""Inert stand-in. Capture a live import without installing a vulnerable release."""
import json
import yaml
from sentinel_agent.capture import snapshot

def process():
    return yaml.load("inert fixture")


print(json.dumps(snapshot(process), sort_keys=True))
