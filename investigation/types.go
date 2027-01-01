// Package investigation builds conditional investigation plans and evaluates
// historical evidence. It does not run attacks, modify security policy, or infer
// compromise from vulnerability presence alone.
package investigation

import "time"

const EngineVersion = "cert-investigation-v2"
const (
	MaxUploadBytes = 8 << 20
	MaxRows        = 10000
	MaxEvents      = 2000
	MaxRecordBytes = 128 << 10
	MaxReadBytes   = 4096 // how much of one record an investigating AI is given
)

type Asset struct {
	URL    string `json:"url"`
	Domain string `json:"domain"`
	IP     string `json:"ip"`
	Port   int    `json:"port"`
}
type FindingContext struct {
	Name      string  `json:"name"`
	VulnClass string  `json:"vuln_class"`
	Summary   string  `json:"summary"`
	Evidence  string  `json:"evidence"`
	Assets    []Asset `json:"assets"`
}
type Scope struct {
	Target     string    `json:"target"`
	PathPrefix string    `json:"path_prefix"`
	Start      time.Time `json:"start"`
	End        time.Time `json:"end"`
}
type Mapping struct {
	Timestamp        string `json:"timestamp"`
	EventID          string `json:"event_id"`
	Target           string `json:"target"`
	Path             string `json:"path"`
	SourceIP         string `json:"source_ip"`
	User             string `json:"user"`
	Session          string `json:"session"`
	Action           string `json:"action"`
	Status           string `json:"status"`
	Bytes            string `json:"bytes"`
	VerificationID   string `json:"verification_id"`
	EventKind        string `json:"event_kind"`
	ResponseComplete string `json:"response_complete"`
}

func DefaultMapping() Mapping {
	return Mapping{Timestamp: "timestamp", EventID: "id", Target: "target", Path: "path", SourceIP: "source_ip", User: "user", Session: "session", Action: "action", Status: "status", Bytes: "bytes", VerificationID: "artex_verification_id", EventKind: "event_kind", ResponseComplete: "response_complete"}
}

type Reference struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}
type Hypothesis struct {
	ID                 string      `json:"id"`
	Title              string      `json:"title"`
	Statement          string      `json:"statement"`
	Preconditions      []string    `json:"preconditions"`
	RequiredLogs       []string    `json:"required_logs"`
	RequiredFields     []string    `json:"required_fields"`
	Hunt               string      `json:"hunt"`
	BenignAlternatives []string    `json:"benign_alternatives"`
	NextSteps          []string    `json:"next_steps"`
	References         []Reference `json:"references"`
}

// GuidanceFact describes the origin of a saved observation or a scenario
// assumption. Neither kind of guidance establishes historical compromise.
type GuidanceFact struct {
	Text   string `json:"text"`
	Source string `json:"source"`
}
type Plan struct {
	EngineVersion       string         `json:"engine_version"`
	Method              string         `json:"method"`
	Family              string         `json:"family"`
	Summary             string         `json:"summary"`
	VerifiedFacts       []GuidanceFact `json:"verified_facts"`
	ScenarioAssumptions []GuidanceFact `json:"scenario_assumptions"`
	ContextWarnings     []string       `json:"context_warnings"`
	Hypotheses          []Hypothesis   `json:"hypotheses"`
	Limitations         []string       `json:"limitations"`
}
type InputFile struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}
type FileEvidence struct {
	Name    string `json:"name"`
	SHA256  string `json:"sha256"`
	Bytes   int    `json:"bytes"`
	Rows    int    `json:"rows"`
	Content string `json:"content"`
}
type Event struct {
	// Ref is unique to source-file bytes and row. An upstream ID is not assumed
	// globally unique across independent sources.
	Ref              string    `json:"ref"`
	ID               string    `json:"id"`
	Timestamp        time.Time `json:"timestamp"`
	Target           string    `json:"target"`
	Path             string    `json:"path"`
	SourceIP         string    `json:"source_ip,omitempty"`
	User             string    `json:"user,omitempty"`
	Session          string    `json:"session,omitempty"`
	Action           string    `json:"action,omitempty"`
	Status           string    `json:"status,omitempty"`
	Bytes            *int64    `json:"bytes,omitempty"`
	VerificationID   string    `json:"verification_id,omitempty"`
	KnownARTEX       bool      `json:"known_artex"`
	EventKind        string    `json:"event_kind,omitempty"`
	ResponseComplete *bool     `json:"response_complete,omitempty"`
	FileName         string    `json:"file_name"`
	Source           string    `json:"source"`
	SourceAmbiguous  bool      `json:"source_ambiguous,omitempty"`
	Line             int       `json:"line"`
	Raw              string    `json:"raw"`
}
type Stats struct {
	TotalRows           int `json:"total_rows"`
	Selected            int `json:"selected"`
	OutsideWindow       int `json:"outside_window"`
	UnrelatedTarget     int `json:"unrelated_target"`
	UnrelatedPath       int `json:"unrelated_path"`
	InvalidEvents       int `json:"invalid_events"`
	MissingTarget       int `json:"missing_target"`
	KnownARTEX          int `json:"known_artex"`
	UnrecognizedMarkers int `json:"unrecognized_markers"`
	Truncated           int `json:"truncated"`
}
type Collection struct {
	SourceKind           string         `json:"source_kind"`
	CollectedAt          time.Time      `json:"collected_at"`
	Scope                Scope          `json:"scope"`
	Mapping              Mapping        `json:"mapping"`
	CoverageConfirmed    bool           `json:"coverage_confirmed"`
	TargetScopeConfirmed bool           `json:"target_scope_confirmed"`
	Events               []Event        `json:"events"`
	Files                []FileEvidence `json:"files"`
	Complete             bool           `json:"complete"`
	Warnings             []string       `json:"warnings"`
	Stats                Stats          `json:"stats"`
	Query                string         `json:"query,omitempty"`
}

// TargetCount is how many records name one target.
type TargetCount struct {
	Name   string `json:"name"`
	Events int    `json:"events"`
}

// OtherTargets describes the records in the searched logs and period that a
// target-scoped search leaves out. The same server can be logged under several
// names, and nothing in the logs says which names mean the same server.
type OtherTargets struct {
	Events  int           `json:"events"`  // records that name another target
	Names   []TargetCount `json:"names"`   // the busiest of those names
	More    bool          `json:"more"`    // names were left out of the list
	Unnamed int           `json:"unnamed"` // records without a target
	// Unchecked are the index patterns without a target field to count by.
	Unchecked []string `json:"unchecked,omitempty"`
}

// LoggedFields says how many of the records a hunt reads have a value in each
// field, by the names a hunt design may ask for. An index can define a field
// that no record ever fills.
type LoggedFields struct {
	Records int            `json:"records"`
	Fields  map[string]int `json:"fields"`
	LeftOut int            `json:"fields_left_out,omitempty"` // fields with values that Fields does not list
}
type HypothesisResult struct {
	HypothesisID string   `json:"hypothesis_id"`
	Status       string   `json:"status"`
	Summary      string   `json:"summary"`
	EvidenceRefs []string `json:"evidence_refs"`
	NextSteps    []string `json:"next_steps"`
}
type TimelineEntry struct {
	Timestamp   time.Time `json:"timestamp"`
	EvidenceRef string    `json:"evidence_ref"`
	EventID     string    `json:"event_id"`
	Summary     string    `json:"summary"`
	KnownARTEX  bool      `json:"known_artex"`
}
type Signal struct {
	Kind         string   `json:"kind"`
	Key          string   `json:"key"`
	Summary      string   `json:"summary"`
	EvidenceRefs []string `json:"evidence_refs"`
}
type Analysis struct {
	EngineVersion   string             `json:"engine_version"`
	Summary         string             `json:"summary"`
	Hypotheses      []HypothesisResult `json:"hypotheses"`
	Timeline        []TimelineEntry    `json:"timeline"`
	Signals         []Signal           `json:"signals"`
	Limitations     []string           `json:"limitations"`
	NextSteps       []string           `json:"next_steps"`
	ObservedCount   int                `json:"observed_count"`
	KnownARTEXCount int                `json:"known_artex_count"`
}
