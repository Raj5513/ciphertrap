# CipherTrap - AI-Powered Network Honeytrap & Deception System
Run: `uvicorn app.main:app --host 0.0.0.0 --port 8000`
Decoy: http://localhost:8000/ (admin/admin123, root/toor, or ' OR '1'='1)
SOC:   http://localhost:8000/soc-dashboard (defender / SecureSOC@2026)
Env: TRUST_PROXY=1 to honour X-Forwarded-For behind a reverse proxy; CIPHERTRAP_DB for DB path.
Deploy only on isolated/DMZ hosts. Change SOC credentials for real use.
