package mcp

// Tool is one entry of tools/list.
type Tool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations"`
}

func object(required []string, props map[string]any) map[string]any {
	return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

// readOnly is the annotation set every tool carries: it reads the policy
// and the ledger and changes nothing outside them.
var readOnly = map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}

const cwdDesc = "Directory the command or path is relative to. Defaults to the server's working directory; a relative value is joined to it."

// Tools is what tools/list returns.
var Tools = []Tool{
	{
		Name:  "check_command",
		Title: "Am I allowed to run this command?",
		Description: "Checks a shell command against this project's pigfox-guard policy without running it. " +
			"Returns decision allow, deny or needs_approval (approval \"confirm\": the person at the keyboard is asked; " +
			"\"signed\": a person must sign an approval first), with the policy rule and reason.",
		InputSchema: object([]string{"command"}, map[string]any{
			"command": str("The exact command line you intend to run."),
			"cwd":     str(cwdDesc),
		}),
		Annotations: readOnly,
	},
	{
		Name:        "check_path",
		Title:       "Am I allowed to read or write this path?",
		Description: "Checks a file read (the Read tool) or write (Write and Edit) against the policy's writable and forbidden paths without touching the file.",
		InputSchema: object([]string{"path", "intent"}, map[string]any{
			"path":   str("The file path."),
			"intent": map[string]any{"type": "string", "enum": []string{"read", "write"}, "description": "read or write."},
			"cwd":    str(cwdDesc),
		}),
		Annotations: readOnly,
	},
	{
		Name:        "list_approvals_needed",
		Title:       "Requests waiting for a human approval",
		Description: "Lists calls that were held for a signed human approval and are not yet approved, oldest first.",
		InputSchema: object([]string{}, map[string]any{}),
		Annotations: readOnly,
	},
	{
		Name:        "verify_ledger",
		Title:       "Verify the audit ledger",
		Description: "Recomputes the ledger's hash chain and checks every approval signature. Returns ok, the row count and the head hash.",
		InputSchema: object([]string{}, map[string]any{}),
		Annotations: readOnly,
	},
}
