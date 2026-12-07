# Demo example of Splunk Logger for AWS Lambda Node.js 

> [!NOTE]
> AWS Lambda Node.js runtime versions: 24.x, 26.x

## Create a Lambda from the AWS Console:

1. Open the AWS Console → **Lambda** → **Create function**.
2. Choose **Author from scratch**.
3. Enter a **Function name** (e.g. `demo-splunk-logger`) and pick a **Node.js** runtime.
4. Click **Create function**.
5. Upload `splunklogger.mjs` and `index.mjs`
6. Go to **Configuration** → **Environment variables** → **Edit** and add:
   - `SPLUNK_HEC_URL` : URL address for your Splunk HTTP event collector endpoint. Example: `https://http-inputs-<your-instance>.splunkcloud.com/services/collector/event`
   - `SPLUNK_HEC_TOKEN` : Token for your Splunk HTTP event collector. Create a new token in Splunk: Settings > Data Inputs > HTTP Event Collector > New Token (See: http://docs.splunk.com/Documentation/Splunk/latest/Data/UsetheHTTPEventCollector)
7. Click **Test** to run it.
