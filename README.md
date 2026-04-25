---
title: SportShield Sports Media Protection
emoji: 🛡️
colorFrom: green
colorTo: blue
sdk: docker
app_port: 7860
---

# SportShield: Sports Media Protection

SportShield is a Flask prototype for protected sports-media review. Authorized users upload an image, the app checks it against persisted perceptual hashes in SQLite, and Google Gemini adds a structured AI review with a verdict, media category, risk level, summary, and visible risk signals.

## Prototype Requirements Covered

- Cloud deployment: Docker for Hugging Face Spaces free hosting, plus optional Google Cloud Run via `cloudbuild.yaml`.
- Google AI model/service: Google Gemini through the current `google-genai` SDK.
- Authentication: username/password login, hashed password support, session cookies, logout, and CSRF tokens.
- Media protection: persistent perceptual image hashing, duplicate/reuse detection, and SQLite scan audit history.

## Local Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Set `GEMINI_API_KEY` in your shell or `.env` to enable the Google AI review layer.

```bash
export ADMIN_USERNAME=admin
export ADMIN_PASSWORD=change-me
export SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
export GEMINI_API_KEY=your-google-ai-api-key
export GEMINI_MODEL_NAME=gemini-2.0-flash
export PORT=5001
python3 app.py
```

Open `http://127.0.0.1:5001`.

## Cloud Run Deployment

The included `cloudbuild.yaml` builds a container, pushes it to Artifact Registry, and deploys it to Cloud Run.

Important: Google Cloud Run, Cloud Build, Artifact Registry, and Secret Manager require billing to be enabled on the Google Cloud project. If you do not want to attach billing, use the free Hugging Face Spaces deployment path below instead.

Create the Artifact Registry repository once:

```bash
gcloud artifacts repositories create sports-media \
  --repository-format=docker \
  --location=us-central1
```

Store secrets in Secret Manager:

```bash
printf "your-gemini-api-key" | gcloud secrets create gemini-api-key --data-file=-
python3 -c "import secrets; print(secrets.token_urlsafe(32))" | gcloud secrets create sports-app-secret-key --data-file=-
python3 -c "from werkzeug.security import generate_password_hash; print(generate_password_hash('change-this-password'))" | gcloud secrets create sports-admin-password-hash --data-file=-
```

Grant Cloud Run access to those secrets if needed for your project service account, then deploy:

```bash
gcloud builds submit --config cloudbuild.yaml
```

After deployment, Cloud Run exposes the app URL. The app itself remains protected by SportShield login, while Cloud Run is set to `--allow-unauthenticated` so users can reach the login page.

## Environment Variables

- `ADMIN_USERNAME`: login username.
- `ADMIN_PASSWORD`: plain local password, automatically hashed at startup. Use only for local/demo.
- `ADMIN_PASSWORD_HASH`: hashed password for cloud/prod.
- `SECRET_KEY`: Flask session signing key.
- `GEMINI_API_KEY`: Google AI Studio API key for Gemini.
- `GEMINI_MODEL_NAME`: defaults to `gemini-2.0-flash`.
- `DATABASE_PATH`: defaults to `data/sportshield.db`.
- `SESSION_COOKIE_SECURE`: set to `true` on HTTPS cloud deployments.
- `PORT`: local or platform-provided HTTP port.

## Notes

Uploads are local to the running container, while perceptual hashes and scan audit records persist in SQLite at `DATABASE_PATH`. For production-scale use, move fingerprints and audit events to a managed durable service such as Firestore, Cloud SQL, or Cloud Storage metadata.

## Free Cloud Deployment Without Google Cloud Billing

Use Hugging Face Spaces with the included Dockerfile. This still counts as cloud deployment, and the app still uses a Google AI service because Gemini runs through `GEMINI_API_KEY`.

1. Create a free account at `https://huggingface.co`.
2. Create a new Space.
3. Choose:
   - Space SDK: `Docker`
   - Visibility: `Public` or `Private`
   - Hardware: free CPU
4. Upload/push this project folder to the Space.
5. In the Space settings, add these secrets:
   - `GEMINI_API_KEY`
   - `SECRET_KEY`
   - `ADMIN_USERNAME`
   - `ADMIN_PASSWORD`
   - `GEMINI_MODEL_NAME`

For `SECRET_KEY`, generate a value locally:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

For `GEMINI_API_KEY`, create a free key in Google AI Studio:

```text
https://aistudio.google.com/app/apikey
```

Use `gemini-2.0-flash` for `GEMINI_MODEL_NAME`.

The Gemini API has a free tier. Without enabling paid billing, requests are limited by free-tier quotas and should fail with quota errors rather than charging you.
