/**
 * index.mjs
 * 
 * Demo example of Splunk Logger for AWS Lambda (Node.js 24+)
 *
 * This function logs to a Splunk host using Splunk's HTTP Event Collector API.
 * It used the splunklogger.mjs library for logging to Splunk.
 *
 * Environment Variables (required):
 * - SPLUNK_HEC_URL: URL address for your Splunk HTTP event collector endpoint.
 *   Example: https://http-inputs-<your-instance>.splunkcloud.com/services/collector/event
 *
 * - SPLUNK_HEC_TOKEN: Token for your Splunk HTTP event collector.
 *   Create a new token in Splunk:
 *   Settings > Data Inputs > HTTP Event Collector > New Token
 *   See: http://docs.splunk.com/Documentation/Splunk/latest/Data/UsetheHTTPEventCollector
 *
 * Optional Environment Variables:
 * - SPLUNK_HEC_REJECT_UNAUTHORIZED: Set to 'false' to disable SSL certificate validation
 *   (useful for self-signed certificates in development; not recommended for production)
 *
 * Reference:
 * https://github.com/splunk/splunk-javascript-logging
 * https://github.com/splunk/splunk-aws-serverless-apps
 * 
 * Copyright 2026 CISCO Splunk
 * License: MIT
 */
import { Logger as SplunkLogger } from './splunklogger.mjs';

const loggerConfig = {
    url: process.env.SPLUNK_HEC_URL,
    token: process.env.SPLUNK_HEC_TOKEN,
    rejectUnauthorized: process.env.SPLUNK_HEC_REJECT_UNAUTHORIZED !== 'false',
};

let logger;
try {
    logger = new SplunkLogger(loggerConfig);
} catch (err) {
    console.error('Failed to initialize Splunk logger:', err.message);
    process.exit(1);
}

/**
 * AWS Lambda handler - async function pattern (Node.js 24+)
 * No longer supports callback-based handlers; use async/return or throw instead
 */
export const handler = async (event, context) => {
    console.log('Received event:', JSON.stringify(event, null, 2));

    try {
        // Step 1: Log JSON objects to Splunk
        logger.log(event);

        // Step 2: Log with Lambda context (recommended)
        // This adds Lambda metadata including functionName as source, awsRequestId as field
        logger.log(event, context);

        // Step 3: Log strings with context
        logger.log(`value1 = ${event.key1}`, context);

        // Step 4: Log with user-specified timestamp
        // Useful for forwarding events with embedded timestamps from:
        // - AWS IoT, AWS Kinesis, AWS CloudWatch Logs
        logger.logWithTime(Date.now(), event, context);

        // Step 5: Advanced - log event with custom request parameters
        // See: http://docs.splunk.com/Documentation/Splunk/latest/RESTREF/RESTinput#services.2Fcollector
        logger.logEvent({
            time: Math.floor(Date.now() / 1000),
            host: 'serverless',
            source: `lambda:${context.functionName}`,
            sourcetype: 'httpevent',
            event: event,
        });

        // Step 6: Send all queued events to Splunk in a single batch
        const response = await logger.flushAsync();
        console.log(`Splunk response: ${response || 'OK'}`);

        return event.key1; // Echo back the first key value
    } catch (err) {
        console.error('Handler error:', err);
        throw err;
    }
};
