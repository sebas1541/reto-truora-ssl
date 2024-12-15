package client

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

const (
	baseURL                  = "https://api.ssllabs.com/api/v2/"
	maxRetries               = 3
	retryDelay               = 2 * time.Second
	serverUnavailableDelay   = 15 * time.Minute
	serverOverloadDelay      = 30 * time.Minute
	assessmentUnderWayDelay  = 5 * time.Second
	assessmentInProgressPoll = 10 * time.Second
)

// Configuration options for the Analyze API call
type AnalyzeOptions struct {
	Publish        bool
	StartNew       bool
	FromCache      bool
	MaxAge         int
	All            string
	IgnoreMismatch bool
}

// Manages HTTP communication with SSL Labs API v2 and handles rate limiting
type Client struct {
	baseURL            string
	httpClient         *http.Client
	mutex              sync.RWMutex
	maxAssessments     int
	currentAssessments int
	coolOffPeriod      time.Duration
	lastAssessmentTime time.Time
}

// Creates a new API client with default configuration and rate limiting disabled
func NewClient() *Client {
	return &Client{
		baseURL: baseURL,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		maxAssessments:     1,
		currentAssessments: 0,
		coolOffPeriod:      0,
	}
}

// Reads X-Max-Assessments and X-Current-Assessments headers to update internal rate limits
func (c *Client) updateRateLimits(headers http.Header) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	if maxAssessments := headers.Get("X-Max-Assessments"); maxAssessments != "" {
		if val, err := strconv.Atoi(maxAssessments); err == nil {
			c.maxAssessments = val
		}
	}

	if currentAssessments := headers.Get("X-Current-Assessments"); currentAssessments != "" {
		if val, err := strconv.Atoi(currentAssessments); err == nil {
			c.currentAssessments = val
		}
	}
}

// Updates the cool-off period from the Info response
func (c *Client) updateCoolOffPeriod(coolOffMillis int64) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.coolOffPeriod = time.Duration(coolOffMillis) * time.Millisecond
}

// Verifies if rate limits allow starting a new assessment, returns wait time if not
func (c *Client) canStartNewAssessment() (bool, time.Duration) {
	c.mutex.RLock()
	defer c.mutex.RUnlock()

	// Check if at capacity
	if c.currentAssessments >= c.maxAssessments {
		return false, 0
	}

	// Check cool off period
	if c.coolOffPeriod > 0 {
		timeSinceLastAssessment := time.Since(c.lastAssessmentTime)
		if timeSinceLastAssessment < c.coolOffPeriod {
			waitTime := c.coolOffPeriod - timeSinceLastAssessment
			return false, waitTime
		}
	}

	return true, 0
}

// Records the current timestamp as the start of a new assessment for cool-off tracking
func (c *Client) markAssessmentStarted() {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.lastAssessmentTime = time.Now()
}

// Executes HTTP GET request to the specified endpoint and unmarshals JSON response
func (c *Client) invoke(endpoint string, target interface{}) error {
	url := c.baseURL + endpoint

	req, err := http.NewRequest(http.MethodGet, url, nil)

	if err != nil {
		return err
	}

	res, err := c.httpClient.Do(req)

	if err != nil {
		return err
	}

	defer res.Body.Close()

	// Update rate limits from response headers
	c.updateRateLimits(res.Header)

	body, err := io.ReadAll(res.Body)

	if err != nil {
		return err
	}

	// Handle different status codes according to documentation
	switch res.StatusCode {
	case http.StatusOK:
		return json.Unmarshal(body, target)

	case http.StatusTooManyRequests: // 429
		return &RateLimitError{
			Message:    "Rate limit exceeded. Too many concurrent assessments or requests too fast.",
			RetryAfter: 0,
		}

	case http.StatusServiceUnavailable: // 503
		return &ServiceError{
			StatusCode: 503,
			Message:    "Service unavailable (maintenance)",
			RetryAfter: serverUnavailableDelay,
		}

	case 529: // Service overloaded
		return &ServiceError{
			StatusCode: 529,
			Message:    "Service overloaded",
			RetryAfter: serverOverloadDelay,
		}

	case http.StatusInternalServerError: // 500
		return fmt.Errorf("internal server error")

	case http.StatusBadRequest: // 400
		var apiErr ApiError
		if json.Unmarshal(body, &apiErr) == nil && len(apiErr.Errors) > 0 {
			return fmt.Errorf("API Error: %s", apiErr.Errors[0].Message)
		}
		return fmt.Errorf("bad request: status code %d", res.StatusCode)

	default:
		return fmt.Errorf("unexpected status code: %d", res.StatusCode)
	}
}

// Executes HTTP request with automatic retry logic for service errors
func (c *Client) invokeWithRetry(endpoint string, target interface{}) error {
	err := c.invoke(endpoint, target)
	if err != nil {
		if svcErr, ok := err.(*ServiceError); ok {
			fmt.Printf("Service error %d, waiting %v before retry...\n", svcErr.StatusCode, svcErr.RetryAfter)
			time.Sleep(svcErr.RetryAfter)
			return c.invoke(endpoint, target)
		}
	}
	return err
}

// Initiates a new SSL/TLS assessment for the given domain and polls until completion
func (c *Client) Analyze(domainUrl string) (*Host, error) {
	return c.AnalyzeWithOptions(domainUrl, AnalyzeOptions{
		StartNew: true,
		All:      "done",
	})
}

// Initiates a new SSL/TLS assessment with custom options
func (c *Client) AnalyzeWithOptions(domainUrl string, opts AnalyzeOptions) (*Host, error) {
	// Check if we can start a new assessment (only if starting new)
	if opts.StartNew {
		canStart, waitTime := c.canStartNewAssessment()
		if !canStart {
			if waitTime > 0 {
				return nil, fmt.Errorf("cool-off period in effect, wait %v before starting new assessment", waitTime)
			}
			return nil, fmt.Errorf("maximum concurrent assessments reached (%d/%d)", c.currentAssessments, c.maxAssessments)
		}
	}

	var assesment Host
	params := url.Values{}
	params.Add("host", domainUrl)

	if opts.Publish {
		params.Add("publish", "on")
	}
	if opts.StartNew {
		params.Add("startNew", "on")
	}
	if opts.FromCache {
		params.Add("fromCache", "on")
	}
	if opts.MaxAge > 0 {
		params.Add("maxAge", strconv.Itoa(opts.MaxAge))
	}
	if opts.All != "" {
		params.Add("all", opts.All)
	}
	if opts.IgnoreMismatch {
		params.Add("ignoreMismatch", "on")
	}

	endpoint := "analyze?" + params.Encode()

	err := c.invokeWithRetry(endpoint, &assesment)

	if err != nil {
		return nil, err
	}

	// Mark that we've started a new assessment
	if opts.StartNew {
		c.markAssessmentStarted()
	}

	params.Del("startNew")

	for assesment.Status != "READY" && assesment.Status != "ERROR" {
		fmt.Printf("Polling from server... [Status]: %s\n", assesment.Status)
		if assesment.Status == "IN_PROGRESS" {
			time.Sleep(assessmentInProgressPoll)
		} else {
			time.Sleep(assessmentUnderWayDelay)
		}

		endpoint = "analyze?" + params.Encode()
		err = c.invoke(endpoint, &assesment)
		if err != nil {
			return nil, err
		}
	}
	return &assesment, nil
}

// Retrieves API version, criteria version, and current assessment limits
func (c *Client) GetInfo() (*Info, error) {
	var info Info
	endpoint := "info"

	err := c.invoke(endpoint, &info)
	if err != nil {
		return nil, err
	}

	// Update cool-off period from API response
	if info.NewAssessmentCoolOff > 0 {
		c.updateCoolOffPeriod(info.NewAssessmentCoolOff)
	}

	return &info, nil
}

// Fetches detailed assessment information for a specific endpoint IP address
func (c *Client) GetEndpointData(host string, ip string, fromCache bool) (*Endpoint, error) {
	var endpointData Endpoint
	params := url.Values{}
	params.Add("host", host)
	params.Add("s", ip)

	if fromCache {
		params.Add("fromCache", "on")
	}

	endpoint := "getEndpointData?" + params.Encode()

	err := c.invokeWithRetry(endpoint, &endpointData)

	if err != nil {
		return nil, err
	}
	return &endpointData, nil
}

// Obtains all possible status codes and their English translations from the API
func (c *Client) GetStatusCodes() (*StatusCodes, error) {
	var statusCodes StatusCodes

	endpoint := "getStatusCodes"

	err := c.invokeWithRetry(endpoint, &statusCodes)

	if err != nil {
		return nil, err
	}

	return &statusCodes, nil
}

// Downloads the raw PEM-encoded root certificates used by SSL Labs for trust validation
func (c *Client) GetRootCertsRaw() (string, error) {
	url := c.baseURL + "getRootCertsRaw"

	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}

	res, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()

	// Update rate limits from response headers
	c.updateRateLimits(res.Header)

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return "", err
	}

	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status code error: %d", res.StatusCode)
	}

	return string(body), nil
}
