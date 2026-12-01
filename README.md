# DPM System (Debt & Payment Monitoring)
Run:  docker compose up --build   ->  http://localhost:8000
Default login: admin / admin123  (change it in Users page; set SECRET_KEY in docker-compose.yml)
Data is stored in the `dpm_data` Docker volume (SQLite).
Interest = principal x rate%. Total due = principal + interest + fees.
