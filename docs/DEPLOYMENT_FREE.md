# Free demonstration deployment

**State: prepared and tested locally. Nothing is deployed.** Publishing needs the project owner's approval and accounts.

## Design

One container serves both the interface and the API, so there is one address, no cross-origin setup and no second provider for the frontend. The database is a hosted PostgreSQL.

| Part | Candidate | Why |
|---|---|---|
| Interface and API | Render free web service | Runs the Dockerfile with HTTPS and a health check |
| Database | Supabase free PostgreSQL | Render's own free PostgreSQL is deleted after 30 days |

Blueprint: [infra/free-demo/render.yaml](../infra/free-demo/render.yaml).

## What the hosted copy can and cannot do

A hosted copy holds only the invented Synthetic Demo workspace. Scans are refused in code (`HOSTED_ENVIRONMENT`), no worker runs, and the model, DNS and schedules are off. It refuses to start with insecure cookies, a missing database address, weak or equal passwords, or a model address.

Monitoring therefore does **not** run there. Say so in any presentation.

## Limits, checked by web search on 17 December 2026

Check the official pages again on the day of deployment.

| Provider | Limit | Effect on the demo |
|---|---|---|
| Render | Sleeps after 15 minutes without traffic and takes about a minute to wake | Open the page before presenting |
| Render | 750 instance hours a month per workspace | One service fits; a second may not |
| Render | Files are lost on restart | All data is in the database |
| Supabase | 500 MB per database | The demo needs under 20 MB |
| Supabase | Paused after a week without activity, and resumed by hand | Open the demo weekly, or resume it before use |

Sources: [Render free tier](https://render.com/docs/free), [Supabase pricing](https://supabase.com/pricing).

## Deploy

1. Confirm that the latest commit passes CI and `python scripts/hosted_check.py` locally.
2. Create a Supabase project. Copy its **session pooler** address and change the start to `postgresql+psycopg://`. Add `?sslmode=require`.
3. In Render, create a Blueprint from this repository and select `infra/free-demo/render.yaml`. Do not add a payment card or paid add-ons.
4. Enter the four secret values in Render: the database address, two different passwords of at least 12 characters, and the commit ID as `KAV_RELEASE`.
5. Deploy, then run the read-only smoke test:

```bash
python scripts/hosted_check.py --url https://<service>.onrender.com --viewer-password '<viewer password>'
```

6. Wait 20 minutes and open the page again to see the cold start.
7. Give reviewers the `viewer` account only.

## Reset, roll back, remove

- **Reset:** delete the tables in Supabase and restart the service. It migrates and loads the same synthetic data.
- **Change a password:** change it in Render and restart.
- **Roll back:** redeploy the earlier commit in Render. Migrations so far only add tables and columns, so the older release still runs.
- **Remove:** delete the Render service, then the Supabase project, then check both billing pages.
