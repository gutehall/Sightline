package cli

import (
	"html/template"
	"io"

	"github.com/gutehall/Sightline/internal/rules"
	"github.com/gutehall/Sightline/internal/verdict"
)

type htmlReport struct {
	Version   string
	Plan      string
	Status    string
	Passed    int
	Failed    int
	Unknown   int
	RuleRows  []verdict.Finding
	IdentRows []verdict.Finding
	PathRows  []verdict.Finding
}

var htmlReportTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"badgeClass": func(result string) string {
		switch result {
		case verdict.Allow, verdict.Reachable:
			return "badge pass"
		case verdict.Deny, verdict.Unreachable:
			return "badge fail"
		default:
			return "badge warn"
		}
	},
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sightline Review Report</title>
<style>
  :root {
    --bg: #f8fafc;
    --card: #ffffff;
    --text: #0f172a;
    --muted: #475569;
    --border: #e2e8f0;
    --pass-bg: #dcfce7;
    --pass-fg: #166534;
    --fail-bg: #fee2e2;
    --fail-fg: #991b1b;
    --warn-bg: #fef3c7;
    --warn-fg: #92400e;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 2rem 1.5rem;
    background: var(--bg);
    color: var(--text);
    font: 14px/1.5 system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  }
  .wrap { max-width: 1120px; margin: 0 auto; }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    justify-content: space-between;
    gap: 1rem;
    margin-bottom: 1.5rem;
    padding-bottom: 1rem;
    border-bottom: 1px solid var(--border);
  }
  h1 { margin: 0; font-size: 1.5rem; letter-spacing: -0.01em; }
  .meta { color: var(--muted); font-size: 0.875rem; }
  .meta code { font-family: var(--mono); font-size: 0.85em; }
  .summary {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 0.75rem;
    margin-bottom: 1.5rem;
  }
  .kpi {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.9rem 1rem;
  }
  .kpi-label { color: var(--muted); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi-val { font-size: 1.5rem; font-weight: 700; margin-top: 0.15rem; }
  .kpi-val.pass { color: var(--pass-fg); }
  .kpi-val.fail { color: var(--fail-fg); }
  .kpi-val.warn { color: var(--warn-fg); }
  section {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 8px;
    margin-bottom: 1.25rem;
    overflow: hidden;
  }
  section h2 {
    margin: 0;
    padding: 0.85rem 1rem;
    font-size: 1rem;
    border-bottom: 1px solid var(--border);
    background: #f1f5f9;
  }
  details > summary {
    cursor: pointer;
    padding: 0.85rem 1rem;
    font-weight: 600;
    background: #f1f5f9;
    border-bottom: 1px solid var(--border);
    list-style: none;
  }
  details > summary::-webkit-details-marker { display: none; }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 0.875rem; }
  th, td {
    text-align: left;
    padding: 0.65rem 0.85rem;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }
  th { color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.03em; }
  tr:last-child td { border-bottom: 0; }
  code { font-family: var(--mono); font-size: 0.82rem; word-break: break-word; }
  .badge {
    display: inline-block;
    padding: 0.15rem 0.55rem;
    border-radius: 999px;
    font-size: 0.75rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    white-space: nowrap;
  }
  .badge.pass { background: var(--pass-bg); color: var(--pass-fg); }
  .badge.fail { background: var(--fail-bg); color: var(--fail-fg); }
  .badge.warn { background: var(--warn-bg); color: var(--warn-fg); }
  .evidence { margin: 0; padding-left: 1.1rem; }
  .evidence li { font-family: var(--mono); font-size: 0.8rem; color: var(--muted); word-break: break-word; }
  .empty { padding: 1rem; color: var(--muted); }
  @media print {
    body { background: #ffffff; padding: 0; font-size: 11px; }
    .wrap { max-width: none; }
    section, .kpi { break-inside: avoid; border-color: #cbd5e1; }
    tr { break-inside: avoid; }
    .table-wrap { overflow: visible; }
    section h2, details > summary { background: #f8fafc; }
    .badge { border: 1px solid currentColor; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Sightline Review Report</h1>
      <div class="meta">Plan: <code>{{.Plan}}</code> &middot; Sightline <code>{{.Version}}</code></div>
    </div>
    <span class="badge {{if eq .Status "PASS"}}pass{{else}}fail{{end}}">{{.Status}}</span>
  </header>

  <div class="summary">
    <div class="kpi"><div class="kpi-label">Rules Passed</div><div class="kpi-val pass">{{.Passed}}</div></div>
    <div class="kpi"><div class="kpi-label">Rules Failed</div><div class="kpi-val fail">{{.Failed}}</div></div>
    <div class="kpi"><div class="kpi-label">Rules Unknown</div><div class="kpi-val warn">{{.Unknown}}</div></div>
    <div class="kpi"><div class="kpi-label">Identity Findings</div><div class="kpi-val">{{len .IdentRows}}</div></div>
    <div class="kpi"><div class="kpi-label">Path Findings</div><div class="kpi-val">{{len .PathRows}}</div></div>
  </div>

  <section>
    <h2>Rule Verdicts ({{len .RuleRows}})</h2>
    {{if .RuleRows}}
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Rule</th><th>Result</th><th>Subject</th><th>Action</th><th>Resource</th><th>Evidence</th></tr>
        </thead>
        <tbody>
          {{range .RuleRows}}
          <tr>
            <td><code>{{.RuleID}}</code></td>
            <td><span class="{{badgeClass .Result}}">{{.Result}}</span></td>
            <td><code>{{.Subject}}</code></td>
            <td><code>{{.Action}}</code></td>
            <td><code>{{.Resource}}</code></td>
            <td><ul class="evidence">{{range .Evidence}}<li>{{.}}</li>{{end}}</ul></td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </div>
    {{else}}
    <div class="empty">No rule findings.</div>
    {{end}}
  </section>

  {{if .PathRows}}
  <section>
    <details open>
      <summary>Path Findings ({{len .PathRows}})</summary>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Result</th><th>Subject</th><th>Action</th><th>Resource</th><th>Evidence</th></tr>
          </thead>
          <tbody>
            {{range .PathRows}}
            <tr>
              <td><span class="{{badgeClass .Result}}">{{.Result}}</span></td>
              <td><code>{{.Subject}}</code></td>
              <td><code>{{.Action}}</code></td>
              <td><code>{{.Resource}}</code></td>
              <td><ul class="evidence">{{range .Evidence}}<li>{{.}}</li>{{end}}</ul></td>
            </tr>
            {{end}}
          </tbody>
        </table>
      </div>
    </details>
  </section>
  {{end}}

  {{if .IdentRows}}
  <section>
    <details>
      <summary>Identity Findings ({{len .IdentRows}})</summary>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Result</th><th>Subject</th><th>Action</th><th>Resource</th><th>Evidence</th></tr>
          </thead>
          <tbody>
            {{range .IdentRows}}
            <tr>
              <td><span class="{{badgeClass .Result}}">{{.Result}}</span></td>
              <td><code>{{.Subject}}</code></td>
              <td><code>{{.Action}}</code></td>
              <td><code>{{.Resource}}</code></td>
              <td><ul class="evidence">{{range .Evidence}}<li>{{.}}</li>{{end}}</ul></td>
            </tr>
            {{end}}
          </tbody>
        </table>
      </div>
    </details>
  </section>
  {{end}}
</div>
</body>
</html>
`))

func writeHTML(w io.Writer, planPath string, v verdict.Verdict) error {
	r := htmlReport{
		Version: Version,
		Plan:    planPath,
		Status:  "PASS",
	}
	for _, f := range v.Findings {
		switch f.Kind {
		case verdict.KindRule:
			r.RuleRows = append(r.RuleRows, f)
			switch {
			case rules.Passed(f):
				r.Passed++
			case f.Result == verdict.Unknown:
				r.Unknown++
				r.Status = "FAIL"
			default:
				r.Failed++
				r.Status = "FAIL"
			}
		case verdict.KindIdentity:
			r.IdentRows = append(r.IdentRows, f)
		case verdict.KindPath:
			r.PathRows = append(r.PathRows, f)
		}
	}
	return htmlReportTmpl.Execute(w, r)
}
