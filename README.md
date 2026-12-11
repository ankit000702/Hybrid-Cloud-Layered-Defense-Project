# Hybrid Cloud Layered Defense Blueprint

A Flask-based educational simulation of a layered security dashboard for a hybrid cloud network.

## Included
- Hybrid topology diagram and editable diagrams.net source.
- Firewall rule table and interactive rule evaluator.
- Sample IDS alert feed and event classifier.
- Filename-only malware indicator demonstration.
- Risk register with likelihood, impact and mitigation.

## Run on Windows
1. Install Python 3.10+ and extract this ZIP.
2. Open the folder in VS Code and open Terminal.
3. Run:
   ```powershell
   py -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   python app.py
   ```
4. Visit http://127.0.0.1:5000

## Deploy on Render
Build command: `pip install -r requirements.txt`
Start command: `gunicorn app:app --bind 0.0.0.0:$PORT`

## Important
This is a classroom simulation. It does not inspect live packets, connect to a real firewall, monitor endpoints, scan file contents, or deploy an IDS/IPS. The malware demo checks only sample filename strings. A clean demo result does not establish that a file is safe. Do not upload or execute unknown files.

## Structure
- `app.py`: Flask routes
- `modules/`: firewall, IDS, malware-demo and risk logic
- `templates/index.html`: dashboard
- `static/style.css`: styling
- `static/topology.svg`: topology image
- `diagrams/network_topology.drawio`: editable diagram
