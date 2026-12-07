/** 
 * splunklogger.mjs
 * Splunk Logger module for Node.js Community
 * 
 * Reference:
 * https://github.com/splunk/splunk-javascript-logging
 * https://github.com/splunk/splunk-aws-serverless-apps
 * 
 * Copyright 2026 CISCO Splunk
 * License: MIT
 */

import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

/**
 * Splunk HTTP Event Collector Logger for AWS Lambda
 * Collects log events and sends them to Splunk via the HEC API
 *
 * @param {Object} config - Configuration object
 * @param {string} config.url - Splunk HEC endpoint URL
 * @param {string} config.token - Splunk HEC authentication token
 * @param {boolean} [config.addMetadata=true] - Add AWS Lambda metadata to events
 * @param {boolean} [config.setSource=true] - Set source field from Lambda context
 * @param {boolean} [config.rejectUnauthorized=false] - Enable certificate validation
 * @throws {Error} If url or token is missing
 */
const Logger = function Logger(config) {
    if (!config || typeof config !== 'object') {
        throw new Error('Logger config must be an object');
    }
    if (!config.url) {
        throw new Error('Logger config must include url');
    }
    if (!config.token) {
        throw new Error('Logger config must include token');
    }

    this.url = config.url;
    this.token = config.token;

    this.addMetadata = config.addMetadata !== false;
    this.setSource = config.setSource !== false;

    try {
        this.parsedUrl = new URL(this.url);
    } catch (err) {
        throw new Error(`Invalid Splunk HEC URL: ${err.message}`);
    }

    const protocol = this.parsedUrl.protocol.slice(0, -1);
    if (!['http', 'https'].includes(protocol)) {
        throw new Error('Splunk HEC URL must use http or https protocol');
    }

    // eslint-disable-next-line import/no-dynamic-require
    this.requester = require(protocol);

    // Initialize request options which can be overridden & extended by consumer as needed
    this.requestOptions = {
        hostname: this.parsedUrl.hostname,
        path: `${this.parsedUrl.pathname}${this.parsedUrl.search}`,
        port: this.parsedUrl.port,
        method: 'POST',
        headers: {
            Authorization: `Splunk ${this.token}`,
            'Content-Type': 'application/json',
        },
        rejectUnauthorized: config.rejectUnauthorized !== false,
    };

    this.payloads = [];
};

/**
 * Log a message with the current timestamp
 * @param {string|Object} message - Message to log (string or JSON object)
 * @param {Object} [context] - AWS Lambda context object (optional)
 * @throws {Error} If message is an array
 */
Logger.prototype.log = function log(message, context) {
    this.logWithTime(Date.now(), message, context);
};

/**
 * Log a message with a specified timestamp
 * Useful for forwarding events with embedded timestamps
 * @param {number} time - Unix timestamp in milliseconds
 * @param {string|Object} message - Message to log
 * @param {Object} [context] - AWS Lambda context object (optional)
 * @throws {Error} If message is an array
 */
Logger.prototype.logWithTime = function logWithTime(time, message, context) {
    const payload = {};

    if (Array.isArray(message)) {
        throw new Error('message argument must be a string or a JSON object, not an array');
    }

    payload.event = message;

    // Add Lambda metadata
    if (typeof context !== 'undefined' && context !== null) {
        if (this.addMetadata && message === Object(message)) {
            payload.event = JSON.parse(JSON.stringify(message)); // deep copy
            if (context.awsRequestId) {
                payload.event.awsRequestId = context.awsRequestId;
            }
        }
        if (this.setSource && context.functionName) {
            payload.source = `lambda:${context.functionName}`;
        }
    }

    payload.time = Math.floor(new Date(time).getTime() / 1000);

    this.logEvent(payload);
};

/**
 * Queue an event payload for transmission
 * @param {Object} payload - Event payload to queue
 * @private
 */
Logger.prototype.logEvent = function logEvent(payload) {
    this.payloads.push(JSON.stringify(payload));
};

/**
 * Send all queued events to Splunk in a single batch
 * @returns {Promise<string>} Response body from Splunk
 * @throws {Error} If the HTTP request fails or Splunk returns an error status
 */
Logger.prototype.flushAsync = function flushAsync() {
    return new Promise((resolve, reject) => {
        if (this.payloads.length === 0) {
            console.log('No events to send');
            resolve('');
            return;
        }

        const payload = this.payloads.join('');
        console.log(`Sending ${this.payloads.length} event(s) to Splunk`);

        const req = this.requester.request(this.requestOptions, (res) => {
            res.setEncoding('utf8');
            let response = '';

            res.on('data', (chunk) => {
                response += chunk;
            });

            res.on('end', () => {
                this.payloads.length = 0;
                if (res.statusCode !== 200) {
                    const error = new Error(
                        `Splunk HEC returned status ${res.statusCode}: ${response}`
                    );
                    error.statusCode = res.statusCode;
                    console.error(error);
                    reject(error);
                    return;
                }
                console.log('Events successfully sent to Splunk');
                resolve(response);
            });

            res.on('error', (err) => {
                this.payloads.length = 0;
                console.error('Response stream error:', err);
                reject(err);
            });
        });

        req.on('error', (err) => {
            this.payloads.length = 0;
            console.error('Request error:', err);
            reject(err);
        });

        req.write(payload, 'utf8');
        req.end();
    });
};

export { Logger };
