# Create a Lambda from the AWS Console

1. Open the AWS Console → **Lambda** → **Create function**.
2. Choose **Author from scratch**.
3. Enter a **Function name** (e.g. `splunk-logging`) and pick a **Node.js** runtime.
4. Click **Create function**.
5. Upload `index.mjs` and `splunklogger.mjs`.
6. Go to **Configuration** → **Environment variables** → **Edit** and add:
   - `SPLUNK_HEC_URL`
   - `SPLUNK_HEC_TOKEN`
7. Click **Test** to run it.
