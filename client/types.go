package client

import (
	"fmt"
	"time"
)

// SSL Labs API Response Types

type Host struct {
	Host            string     `json:"host"`
	Port            int        `json:"port"`
	Protocol        string     `json:"protocol"`
	IsPublic        bool       `json:"isPublic"`
	Status          string     `json:"status"`
	StatusMessage   string     `json:"statusMessage"`
	StartTime       int64      `json:"startTime"`
	TestTime        int64      `json:"testTime"`
	EngineVersion   string     `json:"engineVersion"`
	CriteriaVersion string     `json:"criteriaVersion"`
	CacheExpiryTime int64      `json:"cacheExpiryTime"`
	Endpoints       []Endpoint `json:"endpoints"`
	CertHostNames   []string   `json:"certHostnames"`
}

type Endpoint struct {
	IPAddress            string           `json:"ipAddress"`
	ServerName           string           `json:"serverName"`
	StatusMessage        string           `json:"statusMessage"`
	StatusDetails        string           `json:"statusDetails"`
	StatusDetailsMessage string           `json:"statusDetailsMessage"`
	Grade                string           `json:"grade"`
	GradeTrustIgnored    string           `json:"gradeTrustIgnored"`
	HasWarnings          bool             `json:"hasWarnings"`
	IsExceptional        bool             `json:"isExceptional"`
	Progress             int              `json:"progress"`
	Duration             int              `json:"duration"`
	ETA                  int              `json:"eta"`
	Delegation           int              `json:"delegation"`
	Details              *EndpointDetails `json:"details"`
}

type EndpointDetails struct {
	HostStartTime            int64      `json:"hostStartTime"`
	Key                      Key        `json:"key"`
	Cert                     Cert       `json:"cert"`
	Chain                    Chain      `json:"chain"`
	Protocols                []Protocol `json:"protocols"`
	Suites                   Suites     `json:"suites"`
	ServerSignature          string     `json:"serverSignature"`
	PrefixDelegation         bool       `json:"prefixDelegation"`
	NonPrefixDelegation      bool       `json:"nonPrefixDelegation"`
	VulnBeast                bool       `json:"vulnBeast"`
	RenegSupport             int        `json:"renegSupport"`
	SessionResumption        int        `json:"sessionResumption"`
	CompressionMethods       int        `json:"compressionMethods"`
	SupportsNpn              bool       `json:"supportsNpn"`
	NpnProtocols             string     `json:"npnProtocols"`
	SessionTickets           int        `json:"sessionTickets"`
	OcspStapling             bool       `json:"ocspStapling"`
	StaplingRevocationStatus int        `json:"staplingRevocationStatus"`
	SniRequired              bool       `json:"sniRequired"`
	HTTPStatusCode           int        `json:"httpStatusCode"`
	HTTPForwarding           string     `json:"httpForwarding"`
	SupportsRC4              bool       `json:"supportsRc4"`
	RC4WithModern            bool       `json:"rc4WithModern"`
	RC4Only                  bool       `json:"rc4Only"`
	ForwardSecrecy           int        `json:"forwardSecrecy"`
	Heartbleed               bool       `json:"heartbleed"`
	Heartbeat                bool       `json:"heartbeat"`
	OpenSSLCCS               int        `json:"openSslCcs"`
	Poodle                   bool       `json:"poodle"`
	PoodleTLS                int        `json:"poodleTls"`
	FallbackSCSV             bool       `json:"fallbackScsv"`
	Freak                    bool       `json:"freak"`
	HasSct                   int        `json:"hasSct"`
	DHPrimes                 []string   `json:"dhPrimes"`
	DHUsesKnownPrimes        int        `json:"dhUsesKnownPrimes"`
	DHYsReuse                bool       `json:"dhYsReuse"`
	Logjam                   bool       `json:"logjam"`
	ChaCha20Preference       bool       `json:"chaCha20Preference"`
}

type Info struct {
	Version              string   `json:"version"`
	CriteriaVersion      string   `json:"criteriaVersion"`
	MaxAssessments       int      `json:"maxAssessments"`
	CurrentAssessments   int      `json:"currentAssessments"`
	NewAssessmentCoolOff int64    `json:"newAssessmentCoolOff"`
	Messages             []string `json:"messages"`
}

type Key struct {
	Size       int    `json:"size"`
	Strength   int    `json:"strength"`
	Alg        string `json:"alg"`
	DebianFlaw bool   `json:"debianFlaw"`
	Q          *int   `json:"q"`
}

type Cert struct {
	Subject              string   `json:"subject"`
	CommonNames          []string `json:"commonNames"`
	AltNames             []string `json:"altNames"`
	NotBefore            int64    `json:"notBefore"`
	NotAfter             int64    `json:"notAfter"`
	IssuerSubject        string   `json:"issuerSubject"`
	SigAlg               string   `json:"sigAlg"`
	IssuerLabel          string   `json:"issuerLabel"`
	RevocationInfo       int      `json:"revocationInfo"`
	CRLURIs              []string `json:"crlURIs"`
	OCSPURIs             []string `json:"ocspURIs"`
	RevocationStatus     int      `json:"revocationStatus"`
	CRLRevocationStatus  int      `json:"crlRevocationStatus"`
	OCSPRevocationStatus int      `json:"ocspRevocationStatus"`
	SGC                  int      `json:"sgc"`
	ValidationType       string   `json:"validationType"`
	Issues               int      `json:"issues"`
	SCT                  bool     `json:"sct"`
}

type Chain struct {
	Certs  []ChainCert `json:"certs"`
	Issues int         `json:"issues"`
}

type ChainCert struct {
	Subject              string `json:"subject"`
	Label                string `json:"label"`
	NotBefore            int64  `json:"notBefore"`
	NotAfter             int64  `json:"notAfter"`
	IssuerSubject        string `json:"issuerSubject"`
	IssuerLabel          string `json:"issuerLabel"`
	SigAlg               string `json:"sigAlg"`
	Issues               int    `json:"issues"`
	KeyAlg               string `json:"keyAlg"`
	KeySize              int    `json:"keySize"`
	KeyStrength          int    `json:"keyStrength"`
	RevocationStatus     int    `json:"revocationStatus"`
	CRLRevocationStatus  int    `json:"crlRevocationStatus"`
	OCSPRevocationStatus int    `json:"ocspRevocationStatus"`
	Raw                  string `json:"raw"`
}

type Protocol struct {
	ID               int    `json:"id"`
	Name             string `json:"name"`
	Version          string `json:"version"`
	V2SuitesDisabled bool   `json:"v2SuitesDisabled"`
	Q                *int   `json:"q"`
}

type Suites struct {
	List       []Suite `json:"list"`
	Preference bool    `json:"preference"`
}

type Suite struct {
	ID             int    `json:"id"`
	Name           string `json:"name"`
	CipherStrength int    `json:"cipherStrength"`
	DHStrength     int    `json:"dhStrength"`
	DHP            int    `json:"dhP"`
	DHG            int    `json:"dhG"`
	DHYs           int    `json:"dhYs"`
	ECDHBits       int    `json:"ecdhBits"`
	ECDHStrength   int    `json:"ecdhStrength"`
	Q              *int   `json:"q"`
}

type ApiError struct {
	Errors []struct {
		Field   string `json:"field"`
		Message string `json:"message"`
	} `json:"errors"`
}

type StatusCodes struct {
	StatusDetails []string `json:"statusDetails"`
}

// Internal Error Types

// Indicates too many concurrent assessments or requests submitted too quickly (HTTP 429)
type RateLimitError struct {
	Message    string
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	return e.Message
}

// Indicates the API is temporarily unavailable due to maintenance or overload (HTTP 503/529)
type ServiceError struct {
	StatusCode int
	Message    string
	RetryAfter time.Duration
}

func (e *ServiceError) Error() string {
	return fmt.Sprintf("%s (retry after %v)", e.Message, e.RetryAfter)
}
