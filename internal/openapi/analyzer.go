
package openapi

import "fmt"

const (
	RuleMissingOperationSecurity = "OPENAPI-001"
)

// SecurityFinding represents a security observation discovered
// while analysing an OpenAPI specification.
type SecurityFinding struct {
	RuleID      string `json:"rule_id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Category    string `json:"category"`
	Description string `json:"description"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
	Endpoint    string `json:"endpoint"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	OperationID string `json:"operation_id,omitempty"`
}

// AnalyzeSecurity reviews the security declarations of every
// endpoint in a parsed OpenAPI specification.
//
// An endpoint without a declared security requirement is reported
// as an informational observation. It is not automatically treated
// as a vulnerability because some API operations are intentionally public.
func AnalyzeSecurity(spec *ParsedSpec) []SecurityFinding {
	findings := make([]SecurityFinding, 0)

	if spec == nil {
		return findings
	}

	for _, endpoint := range spec.Endpoints {
		if endpoint.SecurityDeclared {
			continue
		}

		method := NormalizeMethod(endpoint.Method)

		if method == "" {
			method = "UNKNOWN"
		}

		evidence := fmt.Sprintf(
			"OpenAPI operation %s %s has security_declared=false.",
			method,
			endpoint.Path,
		)

		findings = append(findings, SecurityFinding{
			RuleID:   RuleMissingOperationSecurity,
			Title:    "No security requirement declared for API operation",
			Severity: "Info",
			Category: "OpenAPI Security",

			Description: fmt.Sprintf(
				"The OpenAPI specification does not declare a security requirement for %s %s. "+
					"This may be intentional for a public operation, but its access policy should be reviewed.",
				method,
				endpoint.Path,
			),

			Evidence: evidence,

			Remediation: "Confirm whether this operation is intended to be public. "+
				"If authentication is required, define an appropriate security scheme "+
				"and apply a security requirement at the operation or specification level.",

			Endpoint:    endpoint.Path,
			Method:      method,
			Path:        endpoint.Path,
			OperationID: endpoint.OperationID,
		})
	}

	return findings
}
