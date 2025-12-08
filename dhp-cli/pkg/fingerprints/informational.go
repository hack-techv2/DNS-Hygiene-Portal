package fingerprints

import (
	"regexp"
	"strings"
)

// InformationalService represents a service that has dangling DNS but is NOT exploitable
type InformationalService struct {
	Name           string
	Patterns       []*regexp.Regexp
	Reason         string
	Recommendation string
}

// Informational services - dangling but NOT exploitable
var informationalServices = []InformationalService{
	{
		Name: "AWS CloudFront",
		Patterns: []*regexp.Regexp{
			regexp.MustCompile(`\.cloudfront\.net$`),
			regexp.MustCompile(`d[a-z0-9]+\.cloudfront\.net$`),
		},
		Reason:         "CloudFront distribution IDs are globally unique. AWS requires Domain Ownership Verification.",
		Recommendation: "Clean up for DNS hygiene. No security risk.",
	},
	{
		Name: "AWS ELB",
		Patterns: []*regexp.Regexp{
			regexp.MustCompile(`elb\.amazonaws\.com$`),
			regexp.MustCompile(`\.elb\.amazonaws\.com$`),
			regexp.MustCompile(`\.elb\.[a-z0-9-]+\.amazonaws\.com$`),
			regexp.MustCompile(`^[a-z0-9-]+\.elb\.[a-z0-9-]+\.amazonaws\.com$`),
			regexp.MustCompile(`-[a-f0-9]{16}\.elb\.[a-z0-9-]+\.amazonaws\.com$`),
			regexp.MustCompile(`-\d{9,}\..*\.elb\.amazonaws\.com$`),
		},
		Reason:         "ELB endpoints contain permanent, random numerical identifiers. Cannot be taken over.",
		Recommendation: "Clean up for DNS hygiene. No takeover risk.",
	},
	{
		Name: "AWS API Gateway",
		Patterns: []*regexp.Regexp{
			regexp.MustCompile(`\.execute-api\.[a-z0-9-]+\.amazonaws\.com$`),
			regexp.MustCompile(`^[a-z0-9]{10}\.execute-api\.[a-z0-9-]+\.amazonaws\.com$`),
		},
		Reason:         "API Gateway endpoints contain randomly generated API IDs that are globally unique.",
		Recommendation: "Clean up for DNS hygiene. No takeover risk.",
	},
	{
		Name: "Heroku Modern (herokudns)",
		Patterns: []*regexp.Regexp{
			regexp.MustCompile(`\.herokudns\.com$`),
			regexp.MustCompile(`-[a-z0-9]{7,}\.herokudns\.com$`),
		},
		Reason:         "Modern Heroku DNS (herokudns.com) uses random security tokens. Cannot be taken over.",
		Recommendation: "Clean up for DNS hygiene. Legacy herokuapp.com is still vulnerable, but herokudns.com is not.",
	},
}

// IsInformationalService checks if a CNAME points to a service that is dangling but NOT exploitable
// Returns the service info if it's informational, nil otherwise
func IsInformationalService(cname string) *InformationalService {
	cnameLower := strings.ToLower(strings.TrimSuffix(cname, "."))

	for i := range informationalServices {
		for _, pattern := range informationalServices[i].Patterns {
			if pattern.MatchString(cnameLower) {
				return &informationalServices[i]
			}
		}
	}

	return nil
}

// GetInformationalServiceName returns the name of an informational service if matched
func GetInformationalServiceName(cname string) string {
	svc := IsInformationalService(cname)
	if svc != nil {
		return svc.Name
	}
	return ""
}
