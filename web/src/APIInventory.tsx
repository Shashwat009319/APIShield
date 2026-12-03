
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import type { ChangeEvent } from "react";
import "./APIInventory.css";

const API_BASE =
  import.meta.env.VITE_API_BASE_URL ?? "http://127.0.0.1:8080";

// API endpoint returned by the Go backend.
type ApiEndpoint = {
  path?: string;
  Path?: string;
  method?: string;
  Method?: string;
  operation_id?: string;
  OperationID?: string;
  summary?: string;
  Summary?: string;
  security_declared?: boolean;
  SecurityDeclared?: boolean;
  security_schemes?: string[];
  SecuritySchemes?: string[];
};

// Specification IDs are strings, not numbers.
type ApiSpec = {
  id?: string;
  ID?: string;
  title?: string;
  Title?: string;
  version?: string;
  Version?: string;
  openapi_version?: string;
  OpenAPIVersion?: string;
  description?: string;
  Description?: string;
  endpoint_count?: number;
  EndpointCount?: number;
  imported_at?: string;
  ImportedAt?: string;
  endpoints?: ApiEndpoint[];
  Endpoints?: ApiEndpoint[];
};

// Persisted security finding returned by PostgreSQL.
type ApiFinding = {
  id: number;
  spec_id: string;
  rule_id: string;
  title: string;
  severity: string;
  category: string;
  description: string;
  evidence: string;
  remediation: string;
  endpoint: string;
  method: string;
  path: string;
  operation_id?: string;
  status: string;
  created_at: string;
};

type ApiError = {
  error?: string;
  message?: string;
};

type SpecListResponse = {
  specs?: ApiSpec[];
  Specs?: ApiSpec[];
};

type SpecDetailResponse = {
  id?: string;
  ID?: string;
  spec?: ApiSpec;
  Spec?: ApiSpec;
};

type FindingsResponse = {
  spec_id?: string;
  SpecID?: string;
  count?: number;
  findings?: ApiFinding[];
  Findings?: ApiFinding[];
};

// Specification helpers.
function getSpecId(spec: ApiSpec): string {
  return spec.id ?? spec.ID ?? "";
}

function getSpecTitle(spec: ApiSpec): string {
  return spec.title ?? spec.Title ?? "Untitled API";
}

function getSpecVersion(spec: ApiSpec): string {
  return spec.version ?? spec.Version ?? "Unknown";
}

function getSpecOpenAPIVersion(spec: ApiSpec): string {
  return spec.openapi_version ?? spec.OpenAPIVersion ?? "Unknown";
}

function getSpecDescription(spec: ApiSpec): string {
  return spec.description ?? spec.Description ?? "";
}

function getSpecEndpointCount(spec: ApiSpec): number {
  return spec.endpoint_count ?? spec.EndpointCount ?? 0;
}

function getSpecEndpoints(spec: ApiSpec): ApiEndpoint[] {
  return spec.endpoints ?? spec.Endpoints ?? [];
}

// Endpoint helpers.
function getEndpointPath(endpoint: ApiEndpoint): string {
  return endpoint.path ?? endpoint.Path ?? "/";
}

function getEndpointMethod(endpoint: ApiEndpoint): string {
  return (endpoint.method ?? endpoint.Method ?? "GET").toUpperCase();
}

function getEndpointSummary(endpoint: ApiEndpoint): string {
  return endpoint.summary ?? endpoint.Summary ?? "";
}

function getEndpointOperationId(endpoint: ApiEndpoint): string {
  return endpoint.operation_id ?? endpoint.OperationID ?? "";
}

function isSecurityDeclared(endpoint: ApiEndpoint): boolean {
  return endpoint.security_declared ?? endpoint.SecurityDeclared ?? false;
}

// Formatting helpers.
function formatDate(value?: string): string {
  if (!value) return "Date unavailable";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) return value;

  return date.toLocaleString();
}

function methodClass(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
      return "method-get";
    case "POST":
      return "method-post";
    case "PUT":
      return "method-put";
    case "PATCH":
      return "method-patch";
    case "DELETE":
      return "method-delete";
    default:
      return "method-other";
  }
}

function severityClass(severity: string): string {
  return severity.toLowerCase().replace(/[^a-z0-9-]/g, "");
}

// Shared HTTP request helper.
async function apiRequest<T>(
  path: string,
  options?: RequestInit,
): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, options);

  const data: unknown = await response.json().catch(() => null);

  if (!response.ok) {
    const errorData = data as ApiError | null;

    throw new Error(
      errorData?.error ??
        errorData?.message ??
        `Request failed with HTTP ${response.status}`,
    );
  }

  return data as T;
}

export default function APIInventory() {
  const [specs, setSpecs] = useState<ApiSpec[]>([]);
  const [selectedSpec, setSelectedSpec] = useState<ApiSpec | null>(null);
  const [selectedSpecId, setSelectedSpecId] = useState<string | null>(null);

  const [findings, setFindings] = useState<ApiFinding[]>([]);

  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [findingsLoading, setFindingsLoading] = useState(false);
  const [uploading, setUploading] = useState(false);

  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [findingsError, setFindingsError] = useState("");
  const [searchQuery, setSearchQuery] = useState("");

  const fileInputRef = useRef<HTMLInputElement>(null);

  // Load imported specifications.
  const loadSpecs = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const response = await apiRequest<SpecListResponse>(
        "/api/v1/specs",
      );

      const loadedSpecs = response.specs ?? response.Specs ?? [];

      setSpecs(loadedSpecs);

      return loadedSpecs;
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to load API specifications.",
      );

      return [];
    } finally {
      setLoading(false);
    }
  }, []);

  // Retrieve persisted findings for a selected specification.
  const loadFindings = useCallback(async (id: string) => {
    setFindingsLoading(true);
    setFindingsError("");
    setFindings([]);

    try {
      const response = await apiRequest<FindingsResponse>(
        `/api/v1/specs/${encodeURIComponent(id)}/findings`,
      );

      setFindings(response.findings ?? response.Findings ?? []);
    } catch (err) {
      setFindingsError(
        err instanceof Error
          ? err.message
          : "Unable to load API security findings.",
      );
    } finally {
      setFindingsLoading(false);
    }
  }, []);

  // Retrieve specification details and then its findings.
  const loadSpecDetails = useCallback(
    async (id: string) => {
      if (!id) {
        setError("The selected specification has no valid ID.");
        return;
      }

      setDetailLoading(true);
      setError("");
      setFindingsError("");
      setFindings([]);

      try {
        const response = await apiRequest<SpecDetailResponse>(
          `/api/v1/specs/${encodeURIComponent(id)}`,
        );

        const spec = response.spec ?? response.Spec;

        if (!spec) {
          throw new Error(
            "The API specification details were not returned.",
          );
        }

        setSelectedSpec(spec);
        setSelectedSpecId(id);

        await loadFindings(id);
      } catch (err) {
        setError(
          err instanceof Error
            ? err.message
            : "Unable to load specification details.",
        );

        setSelectedSpec(null);
        setSelectedSpecId(null);
        setFindings([]);
      } finally {
        setDetailLoading(false);
      }
    },
    [loadFindings],
  );

  useEffect(() => {
    void loadSpecs();
  }, [loadSpecs]);

  // Import an OpenAPI specification.
  const handleFileChange = async (
    event: ChangeEvent<HTMLInputElement>,
  ) => {
    const file = event.target.files?.[0];

    if (!file) return;

    const allowedExtensions = [".yaml", ".yml", ".json"];
    const fileName = file.name.toLowerCase();

    if (
      !allowedExtensions.some((extension) =>
        fileName.endsWith(extension),
      )
    ) {
      setError("Please upload an OpenAPI YAML, YML, or JSON file.");
      event.target.value = "";
      return;
    }

    if (file.size > 2 * 1024 * 1024) {
      setError("The file exceeds the 2 MB upload limit.");
      event.target.value = "";
      return;
    }

    setUploading(true);
    setError("");
    setSuccess("");

    try {
      const formData = new FormData();
      formData.append("file", file);

      const response = await apiRequest<SpecDetailResponse>(
        "/api/v1/specs",
        {
          method: "POST",
          body: formData,
        },
      );

      const uploadedSpec = response.spec ?? response.Spec;

      const uploadedId =
        response.id ??
        response.ID ??
        (uploadedSpec ? getSpecId(uploadedSpec) : "");

      setSuccess("OpenAPI specification imported successfully.");

      await loadSpecs();

      if (uploadedId) {
        await loadSpecDetails(uploadedId);
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "An unexpected error occurred during upload.",
      );
    } finally {
      setUploading(false);

      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
    }
  };

  // Filter specifications by title or version.
  const filteredSpecs = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();

    if (!query) return specs;

    return specs.filter((spec) => {
      const title = getSpecTitle(spec).toLowerCase();
      const version = getSpecVersion(spec).toLowerCase();

      return title.includes(query) || version.includes(query);
    });
  }, [specs, searchQuery]);

  // Calculate selected specification metrics.
  const endpoints = selectedSpec
    ? getSpecEndpoints(selectedSpec)
    : [];

  const securedCount = endpoints.filter(isSecurityDeclared).length;

  const criticalCount = findings.filter(
    (finding) => finding.severity.toLowerCase() === "critical",
  ).length;

  const highCount = findings.filter(
    (finding) => finding.severity.toLowerCase() === "high",
  ).length;

  const infoCount = findings.filter(
    (finding) => finding.severity.toLowerCase() === "info",
  ).length;

  return (
    <section className="api-inventory-page">
      <div className="intro-row">
        <div>
          <p className="eyebrow">API SECURITY</p>
          <h1>API Inventory</h1>
          <p className="page-description">
            Import OpenAPI specifications, inspect discovered endpoints,
            and review security findings generated by APIShield.
          </p>
        </div>

        <div className="inventory-upload-actions">
          <input
            ref={fileInputRef}
            type="file"
            accept=".yaml,.yml,.json,application/json"
            onChange={handleFileChange}
            hidden
          />

          <button
            type="button"
            className="run-button"
            disabled={uploading}
            onClick={() => fileInputRef.current?.click()}
          >
            {uploading ? "Importing..." : "Import OpenAPI Spec"}
          </button>

          <button
            type="button"
            className="secondary-action"
            disabled={loading}
            onClick={() => void loadSpecs()}
          >
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="feedback-message error-message" role="alert">
          {error}
        </div>
      )}

      {success && (
        <div className="feedback-message success-message" role="status">
          {success}
        </div>
      )}

      <div className="inventory-metrics">
        <div className="metric">
          <div className="metric-heading">
            Imported specifications
          </div>
          <div className="metric-number">{specs.length}</div>
          <div className="metric-note">
            OpenAPI documents stored
          </div>
        </div>

        <div className="metric">
          <div className="metric-heading">
            Discovered endpoints
          </div>
          <div className="metric-number">
            {selectedSpec ? endpoints.length : "—"}
          </div>
          <div className="metric-note">
            {selectedSpec
              ? "Endpoints in selected specification"
              : "Select a specification to inspect"}
          </div>
        </div>

        <div className="metric">
          <div className="metric-heading">
            Security declared
          </div>
          <div className="metric-number">
            {selectedSpec ? securedCount : "—"}
          </div>
          <div className="metric-note">
            Endpoints with declared security requirements
          </div>
        </div>

        <div className="metric">
          <div className="metric-heading">
            Security findings
          </div>
          <div className="metric-number">
            {selectedSpec ? findings.length : "—"}
          </div>
          <div className="metric-note">
            {selectedSpec
              ? "Findings stored for this specification"
              : "Select a specification to inspect"}
          </div>
        </div>
      </div>

      <div className="inventory-layout">
        <section className="data-panel inventory-specs-panel">
          <div className="panel-header">
            <div>
              <h2 className="findings-title">Specifications</h2>
              <p className="inventory-subtitle">
                Imported API definitions
              </p>
            </div>

            <span className="inventory-count">
              {specs.length} total
            </span>
          </div>

          <div className="inventory-search">
            <input
              type="search"
              value={searchQuery}
              onChange={(event) => setSearchQuery(event.target.value)}
              placeholder="Search specifications..."
              aria-label="Search specifications"
            />
          </div>

          {loading ? (
            <div className="empty-state">
              Loading API specifications...
            </div>
          ) : filteredSpecs.length === 0 ? (
            <div className="empty-state">
              <h3>No specifications found</h3>
              <p>
                Import an OpenAPI YAML or JSON document to populate your
                API inventory.
              </p>
            </div>
          ) : (
            <div className="inventory-spec-list">
              {filteredSpecs.map((spec) => {
                const id = getSpecId(spec);
                const isSelected = selectedSpecId === id;

                return (
                  <button
                    type="button"
                    key={id}
                    className={`inventory-spec-item ${
                      isSelected ? "selected" : ""
                    }`}
                    onClick={() => void loadSpecDetails(id)}
                  >
                    <span className="inventory-spec-icon">
                      API
                    </span>

                    <span className="inventory-spec-info">
                      <strong>{getSpecTitle(spec)}</strong>
                      <span>
                        Version {getSpecVersion(spec)}
                      </span>
                      <span>
                        {getSpecEndpointCount(spec)} endpoints
                      </span>
                    </span>

                    <span className="inventory-spec-arrow">
                      →
                    </span>
                  </button>
                );
              })}
            </div>
          )}
        </section>

        <section className="data-panel inventory-details-panel">
          <div className="panel-header">
            <div>
              <h2 className="findings-title">Endpoint Details</h2>
              <p className="inventory-subtitle">
                Security and operation information
              </p>
            </div>

            {selectedSpec && (
              <span className="inventory-count">
                {endpoints.length} endpoints
              </span>
            )}
          </div>

          {detailLoading ? (
            <div className="empty-state">
              Loading specification details...
            </div>
          ) : !selectedSpec ? (
            <div className="empty-state">
              <h3>Select a specification</h3>
              <p>
                Choose an imported API definition from the left panel to
                inspect its endpoints and security findings.
              </p>
            </div>
          ) : (
            <>
              <div className="inventory-spec-overview">
                <h3>{getSpecTitle(selectedSpec)}</h3>

                <div className="inventory-spec-meta">
                  <span>
                    API version: {getSpecVersion(selectedSpec)}
                  </span>
                  <span>
                    OpenAPI: {getSpecOpenAPIVersion(selectedSpec)}
                  </span>
                </div>

                {getSpecDescription(selectedSpec) && (
                  <p>{getSpecDescription(selectedSpec)}</p>
                )}
              </div>

              {endpoints.length === 0 ? (
                <div className="empty-state">
                  No endpoints were found in this specification.
                </div>
              ) : (
                <div className="table-scroll inventory-endpoints-table">
                  <table>
                    <thead>
                      <tr>
                        <th>Method</th>
                        <th>Endpoint</th>
                        <th>Operation</th>
                        <th>Security</th>
                      </tr>
                    </thead>

                    <tbody>
                      {endpoints.map((endpoint, index) => {
                        const method = getEndpointMethod(endpoint);
                        const path = getEndpointPath(endpoint);
                        const secured = isSecurityDeclared(endpoint);

                        const operationId =
                          getEndpointOperationId(endpoint);

                        const summary = getEndpointSummary(endpoint);

                        return (
                          <tr key={`${method}-${path}-${index}`}>
                            <td>
                              <span
                                className={`inventory-method ${methodClass(
                                  method,
                                )}`}
                              >
                                {method}
                              </span>
                            </td>

                            <td>
                              <code className="inventory-path">
                                {path}
                              </code>
                            </td>

                            <td>
                              <div className="inventory-operation">
                                <strong>
                                  {operationId || "Unnamed operation"}
                                </strong>

                                {summary && <span>{summary}</span>}
                              </div>
                            </td>

                            <td>
                              <span
                                className={`inventory-security ${
                                  secured
                                    ? "security-declared"
                                    : "security-missing"
                                }`}
                              >
                                {secured ? "Declared" : "Not declared"}
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}

              <div className="inventory-security-note">
                <strong>Security interpretation</strong>
                <p>
                  "Not declared" means the OpenAPI definition does not
                  declare a security requirement for that operation. It
                  does not prove that the live endpoint is vulnerable or
                  publicly accessible. Review the API's intended access
                  policy before treating it as a security finding.
                </p>
              </div>

              <div className="inventory-import-date">
                Imported:{" "}
                {formatDate(
                  selectedSpec.imported_at ??
                    selectedSpec.ImportedAt,
                )}
              </div>

              {/* Persisted API security findings */}
              <section className="inventory-findings-section">
                <div className="inventory-findings-header">
                  <div>
                    <span className="eyebrow">
                      SECURITY ANALYSIS / OPENAPI-001
                    </span>

                    <h2>Security Findings</h2>

                    <p>
                      Persisted analysis results for the selected API
                      specification.
                    </p>
                  </div>

                  <button
                    type="button"
                    className="secondary-action"
                    disabled={findingsLoading}
                    onClick={() => {
                      if (selectedSpecId) {
                        void loadFindings(selectedSpecId);
                      }
                    }}
                  >
                    {findingsLoading
                      ? "Refreshing..."
                      : "Refresh findings"}
                  </button>
                </div>

                <div className="inventory-finding-summary">
                  <div className="inventory-finding-stat">
                    <span>Total findings</span>
                    <strong>{findings.length}</strong>
                  </div>

                  <div className="inventory-finding-stat">
                    <span>Critical</span>
                    <strong>{criticalCount}</strong>
                  </div>

                  <div className="inventory-finding-stat">
                    <span>High</span>
                    <strong>{highCount}</strong>
                  </div>

                  <div className="inventory-finding-stat">
                    <span>Informational</span>
                    <strong>{infoCount}</strong>
                  </div>
                </div>

                {findingsError && (
                  <div
                    className="feedback-message error-message"
                    role="alert"
                  >
                    {findingsError}
                  </div>
                )}

                {findingsLoading ? (
                  <div className="empty-state">
                    Loading security findings...
                  </div>
                ) : findingsError ? (
                  <div className="empty-state">
                    Findings could not be loaded. Check the backend
                    connection and refresh.
                  </div>
                ) : findings.length === 0 ? (
                  <div className="empty-state">
                    <h3>No security findings recorded</h3>
                    <p>
                      No findings were returned for this specification.
                      This does not automatically mean the API is secure.
                    </p>
                  </div>
                ) : (
                  <div className="inventory-finding-list">
                    {findings.map((finding) => (
                      <article
                        className="inventory-finding-card"
                        key={finding.id}
                      >
                        <div className="inventory-finding-card-header">
                          <div>
                            <span className="inventory-rule-id">
                              {finding.rule_id}
                            </span>

                            <h3>{finding.title}</h3>
                          </div>

                          <div className="inventory-finding-badges">
                            <span
                              className={`severity severity-${severityClass(
                                finding.severity,
                              )}`}
                            >
                              {finding.severity}
                            </span>

                            <span className="inventory-finding-status">
                              {finding.status}
                            </span>
                          </div>
                        </div>

                        <p className="inventory-finding-description">
                          {finding.description}
                        </p>

                        <div className="inventory-finding-endpoint">
                          <span
                            className={`inventory-method ${methodClass(
                              finding.method,
                            )}`}
                          >
                            {finding.method}
                          </span>

                          <code>
                            {finding.path || finding.endpoint}
                          </code>
                        </div>

                        <div className="inventory-finding-detail">
                          <strong>Evidence</strong>
                          <p>{finding.evidence}</p>
                        </div>

                        <div className="inventory-finding-remediation">
                          <strong>Recommended remediation</strong>
                          <p>{finding.remediation}</p>
                        </div>

                        <div className="inventory-finding-footer">
                          <span>{finding.category}</span>
                          <span>
                            Detected: {formatDate(finding.created_at)}
                          </span>
                        </div>
                      </article>
                    ))}
                  </div>
                )}
              </section>
            </>
          )}
        </section>
      </div>
    </section>
  );
}
