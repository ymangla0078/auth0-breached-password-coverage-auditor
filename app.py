from fastapi import FastAPI, Request, Form
from fastapi.responses import JSONResponse, HTMLResponse
from fastapi.templating import Jinja2Templates
import json
from collections import Counter

app = FastAPI(title="Auth0 Breached Password Coverage Auditor", version="1.0.0")
templates = Jinja2Templates(directory="templates")

@app.get('/health')
def health():
    return {"status":"ok","service":"auth0-breached-password-coverage-auditor"}


def evaluate(connection: dict):
    options = connection.get('options', {}) or {}
    enabled = bool(options.get('brute_force_protection')) or bool(options.get('passwordPolicy'))
    password_policy = str(options.get('passwordPolicy', 'none')).lower()
    breached = options.get('password_no_personal_info') or options.get('password_history')
    score = 0
    findings = []
    if options.get('brute_force_protection'):
        score += 25
    else:
        findings.append('Brute-force protection disabled')
    if password_policy in ('good','excellent'):
        score += 30
    elif password_policy == 'fair':
        score += 15
        findings.append('Password policy is fair; recommend good/excellent')
    else:
        findings.append('Password policy missing/weak')
    if options.get('password_history'):
        score += 20
    else:
        findings.append('Password history not enforced')
    if options.get('password_no_personal_info'):
        score += 25
    else:
        findings.append('Personal-info password checks not enabled')
    return score, findings

@app.post('/analyze')
def analyze(connections_json: str = Form(...)):
    try:
        raw = json.loads(connections_json)
        connections = raw if isinstance(raw, list) else raw.get('connections', [])
    except Exception as e:
        return JSONResponse(status_code=400, content={"error": f"Invalid JSON: {e}"})

    results = []
    for c in connections:
        if c.get('strategy') != 'auth0':
            continue
        score, findings = evaluate(c)
        results.append({
            'name': c.get('name'),
            'id': c.get('id'),
            'score': score,
            'risk': 'high' if score < 50 else 'medium' if score < 80 else 'low',
            'findings': findings
        })

    if not results:
        return {"summary": {"total_db_connections": 0}, "results": []}

    risks = Counter([r['risk'] for r in results])
    return {
        "summary": {
            "total_db_connections": len(results),
            "high_risk": risks.get('high', 0),
            "medium_risk": risks.get('medium', 0),
            "low_risk": risks.get('low', 0)
        },
        "results": sorted(results, key=lambda x: x['score'])
    }

@app.get('/', response_class=HTMLResponse)
def home(request: Request):
    return templates.TemplateResponse('index.html', {"request": request})
