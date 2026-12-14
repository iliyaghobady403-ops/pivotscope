"""Shared fakes: a DoH responder for respx."""

import json

import httpx

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}


def doh(records):
    """records: {(name, type): [data, ...]}"""

    def handler(request: httpx.Request) -> httpx.Response:
        name = request.url.params["name"]
        rtype = request.url.params["type"]
        ans = [{"name": name, "type": TYPES[rtype], "data": d} for d in records.get((name, rtype), [])]
        return httpx.Response(200, content=json.dumps({"Status": 0, "Answer": ans}), headers={"content-type": "application/dns-json"})

    return handler
