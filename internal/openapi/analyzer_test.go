
package openapi

import "testing"

func TestAnalyzeSecurityFindsMissingSecurity(t *testing.T) {
	spec := &ParsedSpec{
		Endpoints: []Endpoint{
			{
				Method:          "GET",
				Path:            "/users",
				OperationID:     "listUsers",
				SecurityDeclared: false,
			},
		},
	}

	findings := AnalyzeSecurity(spec)

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}

	finding := findings[0]

	if finding.RuleID != RuleMissingOperationSecurity {
		t.Errorf("unexpected rule ID: %s", finding.RuleID)
	}

	if finding.Severity != "Info" {
		t.Errorf("expected Info severity, got %s", finding.Severity)
	}

	if finding.Method != "GET" {
		t.Errorf("expected GET method, got %s", finding.Method)
	}

	if finding.Path != "/users" {
		t.Errorf("expected /users path, got %s", finding.Path)
	}

	if finding.OperationID != "listUsers" {
		t.Errorf("expected listUsers operation ID, got %s", finding.OperationID)
	}
}

func TestAnalyzeSecurityIgnoresDeclaredSecurity(t *testing.T) {
	spec := &ParsedSpec{
		Endpoints: []Endpoint{
			{
				Method:           "POST",
				Path:             "/users",
				SecurityDeclared: true,
				SecuritySchemes:  []string{"bearerAuth"},
			},
		},
	}

	findings := AnalyzeSecurity(spec)

	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %d", len(findings))
	}
}

func TestAnalyzeSecurityHandlesNilSpec(t *testing.T) {
	findings := AnalyzeSecurity(nil)

	if findings == nil {
		t.Fatal("expected an initialized empty findings slice")
	}

	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %d", len(findings))
	}
}

func TestAnalyzeSecurityExplicitEmptyRequirement(t *testing.T) {
	document := []byte(`
openapi: 3.0.3
info:
  title: Security Test API
  version: 1.0.0
paths:
  /public:
    get:
      operationId: publicEndpoint
      security: []
      responses:
        "200":
          description: Successful response
`)

	spec, err := Parse(document)
	if err != nil {
		t.Fatalf("failed to parse test specification: %v", err)
	}

	if len(spec.Endpoints) != 1 {
		t.Fatalf("expected 1 endpoint, got %d", len(spec.Endpoints))
	}

	if spec.Endpoints[0].SecurityDeclared {
		t.Fatal("expected explicit empty security requirement to be treated as no declared security")
	}

	findings := AnalyzeSecurity(spec)

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
}
