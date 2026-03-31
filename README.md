teste



gcloud scheduler jobs create http "schedule-sync-cloudflare-cloud-armor" \
  --location="us-central1" \
  --schedule="0 */6 * * *" \
  --uri="https://run.googleapis.com/v2/projects/hotlines-service/locations/us-central1/jobs/sync-cloudflare-cloud-armor:run" \
  --http-method=POST \
  --oauth-service-account-email="cloud-scheduler-run-job-invoke@hotlines-service.iam.gserviceaccount.com"

gcloud run jobs update sync-cloudflare-cloud-armor \
  --image us-central1-docker.pkg.dev/hotlines-service/cloud-run-jobs/cloudarmor-cloudflare-sync:latest \
  --region us-central1