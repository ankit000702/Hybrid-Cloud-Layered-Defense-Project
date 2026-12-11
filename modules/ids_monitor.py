"""Sample IDS events and harmless keyword-based event classification."""
ALERTS = [
 {"time":"09:12:04","source":"10.10.1.24","event":"Repeated failed sign-in pattern","severity":"High","zone":"Users"},
 {"time":"09:18:31","source":"10.10.20.8","event":"Unexpected outbound connection","severity":"Medium","zone":"Application"},
 {"time":"09:26:10","source":"172.20.4.15","event":"Unusual DNS request volume","severity":"Medium","zone":"Cloud VPC"},
 {"time":"09:41:52","source":"10.10.30.12","event":"Sensitive configuration changed","severity":"High","zone":"Database"},
]
def classify(d):
    event = str(d.get("event","")).strip().lower()
    if not event: return {"severity":"Unknown","message":"Enter an event description."}
    checks = [("failed login","High","Repeated authentication failures need review."),
              ("port scan","High","Unexpected service discovery needs review."),
              ("unusual dns","Medium","Unusual DNS patterns need investigation."),
              ("configuration change","Medium","Verify the change was authorized."),
              ("large outbound","High","Review unexpected outbound data transfer.")]
    for key, severity, message in checks:
        if key in event:
            return {"severity":severity,"message":message,"recommendation":"Correlate endpoint, identity, firewall and cloud logs."}
    return {"severity":"Low","message":"No demonstration indicator matched.","recommendation":"Continue monitoring and validate event context."}
