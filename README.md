VOIDX - Python hosting panel

Runs on any host that keeps processes alive: Railway, Render, Koyeb or a VPS (Dockerfile included). Not for Vercel.

Deploy on Railway
1. Push this folder to a GitHub repository, then New Project > Deploy from GitHub.
2. Add a Volume to the service and mount it at /data (projects, accounts and packages live here).
3. Variables: SECRET_KEY (long random text), ADMIN_USER, ADMIN_PASS. Without ADMIN_USER the first account that signs up becomes admin.
4. Settings > Networking > Generate Domain (port 8080).
5. Optional: uptime monitor on /health.

Variables
  SECRET_KEY         required, signs login sessions
  ADMIN_USER/PASS    creates the admin account
  ALLOW_REGISTER     1 (default) or 0 to close sign-ups; also switchable in /admin
  DATA_DIR           default /data in Docker
  PROJECT_QUOTA_MB   file storage per project, default 75
  LIBS_MAX_MB        installed packages per project, default 250
  PROJECT_LIMIT      projects per non-admin user, default 5
  PROJECT_MEM_MB     memory cap per project process, default 0 (off)
  DATABASE_URL       optional Postgres for accounts
  APPS_HOST          optional second domain that serves hosted web apps separately (recommended when strangers can sign up)
Each upload is limited to 15 MB. Git deploy supports public GitHub, GitLab and Bitbucket repositories.
Run locally: pip install -r requirements.txt && python app.py
