# CYBER SENTINEL

Educational Flask project for URL risk indicators, known-official-domain comparison, and employee-directory matching.

## Run in VS Code (Windows PowerShell)

1. Install Python 3.10 or newer.
2. Open this folder in VS Code.
3. Open Terminal and run:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

4. Open http://127.0.0.1:5000 in your browser.

If PowerShell blocks activation, run:
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`
then activate again.

## Employee list

Upload `employees_sample.csv` or your own CSV with columns:
`name,company,role`

Use only employee information supplied or published by the organisation. The current example records are fictional demo data. The uploaded directory is held in memory and resets when the app restarts.

## Important limitations

- This is a prototype, not a definitive phishing verdict or a replacement for a threat-intelligence provider.
- URL checks are heuristic. HTTPS does not mean a site is genuine.
- Domain comparison is a basic similarity check, not a full public-suffix/domain ownership check.
- Employee matching only checks the uploaded dataset. No match does not prove fraud.
- For production, add a trusted threat-intelligence API, persistent database, authentication, rate limiting, logging, CSRF protection, and secure deployment settings.
- Do not deploy with Flask debug mode enabled. Use a production WSGI server and set a strong SECRET_KEY.
