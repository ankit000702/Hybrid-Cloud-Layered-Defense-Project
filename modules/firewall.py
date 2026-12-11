"""Local rule-based firewall simulation; does not filter live network traffic."""
RULES = [
 {"name":"Internet to DMZ web","source":"Internet","destination":"DMZ","protocol":"TCP","port":443,"action":"ALLOW","inspection":"Stateful + WAF"},
 {"name":"Internet to internal","source":"Internet","destination":"Internal","protocol":"ANY","port":0,"action":"DENY","inspection":"Default deny"},
 {"name":"DMZ to application","source":"DMZ","destination":"Application","protocol":"TCP","port":8443,"action":"ALLOW","inspection":"Stateful + application filtering"},
 {"name":"Users to application","source":"Users","destination":"Application","protocol":"TCP","port":443,"action":"ALLOW","inspection":"Stateful inspection"},
 {"name":"Users to database","source":"Users","destination":"Database","protocol":"ANY","port":0,"action":"DENY","inspection":"Network segmentation"},
 {"name":"Application to database","source":"Application","destination":"Database","protocol":"TCP","port":5432,"action":"ALLOW","inspection":"Stateful + logging"},
 {"name":"On-premises to cloud","source":"On-premises","destination":"Cloud VPC","protocol":"TCP","port":443,"action":"ALLOW","inspection":"VPN + cloud firewall"},
 {"name":"Cloud application to database","source":"Cloud App","destination":"Cloud DB","protocol":"TCP","port":5432,"action":"ALLOW","inspection":"Private subnet only"},
]
def evaluate(d):
    try: port = int(d.get("port", 0))
    except (TypeError, ValueError): return {"decision":"INVALID","reason":"Port must be numeric."}
    if not 0 <= port <= 65535: return {"decision":"INVALID","reason":"Port must be 0–65535."}
    for r in RULES:
        if r["source"] == d.get("source") and r["destination"] == d.get("destination") and (r["protocol"] in ("ANY", str(d.get("protocol","TCP")).upper())) and (r["port"] in (0,port)):
            return {"decision":r["action"],"matched_rule":r["name"],"inspection":r["inspection"],"reason":"A demonstration policy matched."}
    return {"decision":"DENY","matched_rule":"Implicit default deny","inspection":"Stateful policy simulation","reason":"No explicit allow rule matched."}
