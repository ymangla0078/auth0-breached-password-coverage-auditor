# Auth0 Breached Password Coverage Auditor (MVP)

Advisory IAM automation MVP to triage risky Auth0 database-connection password-policy configurations.

## Business value
- Quickly identify Auth0 DB connections with weak password controls.
- Prioritize high-risk misconfigurations before audit cycles.
- Produce consistent triage data for IAM/security ops teams.

## Security disclaimer
This tool is **read-only/advisory**. It does **not** modify Auth0 settings.
Use least-privilege tokens and sanitize exports before sharing.

## How to use
1. Start app locally:
   ```bash
   pip install -r requirements.txt
   uvicorn app:app --host 0.0.0.0 --port 10000
   ```
2. Open `http://localhost:10000`.
3. Paste Auth0 connections JSON and click **Analyze**.
4. Use output to create remediation tasks.

## How to get required inputs (Auth0)
1. Go to **Auth0 Dashboard ? Applications ? APIs ? Auth0 Management API**.
2. Create/authorize an M2M app with only `read:connections` scope.
3. Call endpoint:
   `GET /api/v2/connections?strategy=auth0&fields=id,name,strategy,options&include_fields=true`
4. Paste response JSON into the tool.

## API endpoints
- `GET /health` ? health status
- `POST /analyze` with form field `connections_json`

## Render deploy
- Build command: `pip install -r requirements.txt`
- Start command: `uvicorn app:app --host 0.0.0.0 --port $PORT`
- Health path: `/health`
