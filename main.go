package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"regexp"
	"reto-truora-ssl/client"
	"time"
)

func main() {
	run()
}

func run() {
	domainPTR := flag.String("domain", "", "Domain to analyze")
	flag.Parse()

	match, _ := regexp.MatchString(`^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$`, *domainPTR)

	if !match || *domainPTR == "" {
		fmt.Println("Enter a valid domain")
		fmt.Println("Example: truora.com")
		os.Exit(1)
	}

	cli := client.NewClient()

	// Initialize rate limits by calling GetInfo
	fmt.Println("Checking API availability")
	info, err := cli.GetInfo()
	if err != nil {
		log.Fatalf("Failed to get API info: %v", err)
	}
	fmt.Printf("API version: %s | Criteria: %s | Max concurrent assessments: %d\n",
		info.Version, info.CriteriaVersion, info.MaxAssessments)

	fmt.Printf("\nAnalyzing domain: %s\n", *domainPTR)

	hostResult, err := cli.Analyze(*domainPTR)

	if err != nil {
		// Handle rate limiting errors more gracefully
		if rateLimitErr, ok := err.(*client.RateLimitError); ok {
			log.Fatalf("Rate limit error: %v\nPlease wait before trying again.", rateLimitErr)
		}
		if svcErr, ok := err.(*client.ServiceError); ok {
			log.Fatalf("Service error: %v\nPlease retry after: %v", svcErr, svcErr.RetryAfter)
		}
		log.Fatalf("Error: %v", err)
	}

	printReport(hostResult)
}

func printReport(h *client.Host) {
	fmt.Println("\n========================================")
	fmt.Printf("Report for: %s\n", h.Host)
	fmt.Println("========================================")

	fmt.Printf("Test date: %s\n", formatTime(h.StartTime))
	fmt.Printf("Status: %s\n", h.Status)

	fmt.Println("\nDETECTED SERVERS")

	for i, ep := range h.Endpoints {
		fmt.Printf("\n[Server number #%d] \n", i+1)
		fmt.Printf("IP: %s\n", ep.IPAddress)
		fmt.Printf("Grade: %s\n", ep.Grade)
		fmt.Printf("Status Message:\n%s", ep.StatusMessage)

		if ep.Details != nil {
			cert := ep.Details.Cert
			fmt.Printf("Certificate: %s\n", cert.Subject)
			fmt.Printf("Issuer: %s\n", cert.IssuerLabel)
		}
	}
	fmt.Println("========================================")

}

func formatTime(timestamp int64) string {
	if timestamp == 0 {
		return "N/A"
	} else {
		return time.Unix(timestamp/1000, 0).Format("02-01-2006")
	}
}
