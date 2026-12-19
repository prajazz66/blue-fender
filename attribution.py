"""Optional attribution hints for defensive telemetry. Never used for enforcement."""
import re

PRODUCTS = ("artex", "hexstrike", "strix", "shannon", "pentestgpt")
PRODUCT = re.compile(rb"(?i)(artex|hexstrike(?:-ai)?|strix|shannon|pentestgpt)(?:/[a-z0-9._+-]+)?(?:\s|$)")


def identify(scope):
    # This value must come from a trusted, server-side ASGI integration.
    label = scope.get("bluefender.framework")
    if label in PRODUCTS:
        return label, "integration"
    agents = [v for k, v in scope.get("headers", ()) if k.lower()==b"user-agent"]
    if len(agents)==1 and len(agents[0])<=512:
        match = PRODUCT.match(agents[0].strip())
        if match:
            return match[1].lower().decode().removesuffix("-ai"), "self_reported"
    return None, None
