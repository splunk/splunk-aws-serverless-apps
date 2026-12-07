/**
 * Splunk logging for AWS Lambda (Node.js 24+)
 *
 * This function logs to a Splunk host using Splunk's HTTP event collector API.
 *
 * Define the following Environment Variables to configure this function:
 *
 * 1. SPLUNK_HEC_URL: URL address for your Splunk HTTP event collector endpoint.
 * Example with Splunk Cloud https://http-inputs-<your instance>.splunkcloud.com/services/collector/event
 *
 * 2. SPLUNK_HEC_TOKEN: Token for your Splunk HTTP event collector.
 * To create a new token for this Lambda function, refer to Splunk Docs:
 * http://docs.splunk.com/Documentation/Splunk/latest/Data/UsetheHTTPEventCollector#Create_an_Event_Collector_token
 */
import { Logger as SplunkLogger } from './lib/mysplunklogger.mjs';

const loggerConfig = {
    url: process.env.SPLUNK_HEC_URL,
    token: process.env.SPLUNK_HEC_TOKEN,
};
const logger = new SplunkLogger(loggerConfig);

// Node.js 24+ no longer supports callback-based handlers: use an async handler
// that returns its result (or throws) instead of calling callback().
export const handler = async (event, context) => {
    console.log('Received event:', JSON.stringify(event, null, 2));

    // Log JSON objects to Splunk
    logger.log(event);

    // Log JSON objects with optional 'context' argument (recommended)
    // This adds Lambda metadata including functionName as source, awsRequestId as field
    logger.log(event, context);

    // Log strings
    logger.log(`value1 = ${event.key1}`, context);

    // Log with user-specified timestamp - useful for forwarding events with embedded
    // timestamps, such as from AWS IoT, AWS Kinesis, AWS CloudWatch Logs
    logger.logWithTime(Date.now(), event, context);

    // Advanced: log event with user-specified request parameters
    // http://docs.splunk.com/Documentation/Splunk/latest/RESTREF/RESTinput#services.2Fcollector
    logger.logEvent({
        time: Date.now(),
        host: 'serverless',
        source: `lambda:${context.functionName}`,
        sourcetype: 'httpevent',
        event: event,
    });

    // Send all the events in a single batch to Splunk
    const response = await logger.flushAsync();
    console.log(`Response from Splunk:\n${response}`);
    return event.key1; // Echo back the first key value
};
