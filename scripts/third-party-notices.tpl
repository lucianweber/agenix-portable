# Third-Party Notices

agenix-portable binaries include code from the components below. Each component
remains subject to its own license. Full license texts and required notices are
bundled in the accompanying `LICENSES/` directory.

| Component | Version | License | Upstream license |
| --- | --- | --- | --- |
{{- range . }}
| `{{ .Name }}` | `{{ .Version }}` | {{ .LicenseName }} | [Source]({{ .LicenseURL }}) |
{{- end }}
