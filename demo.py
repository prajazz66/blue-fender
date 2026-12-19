"""Loopback demonstration only. Synthetic baseline for exercising the integration."""
import random
from bluefender import Baseline, BlueFender


def demo_model():
    rng = random.Random(7)
    rows = []
    for _ in range(800):
        count = rng.randint(2, 60)
        errors = rng.choice([0, 0, 0, 1, 2])
        rows.append([count, errors, rng.randint(0, errors), errors, rng.randint(1, 2)])
    return Baseline(rows)


async def site(scope, receive, send):
    if scope["type"] != "http":
        raise NotImplementedError
    ok = scope["path"] == "/"
    await send({"type": "http.response.start", "status": 200 if ok else 404,
                "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": b"Blue Fender demo" if ok else b"Missing"})


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(BlueFender(site, model=demo_model(), enforce=True),
                host="127.0.0.1", port=8091, proxy_headers=False, lifespan="off", access_log=False)
