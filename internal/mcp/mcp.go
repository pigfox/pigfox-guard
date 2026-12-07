// Package mcp is pigfox-guard's Model Context Protocol server. It speaks
// newline-delimited JSON-RPC 2.0 over stdio and offers read-only tools that
// let an agent ask "am I allowed to do X?" before it tries.
//
// The server answers through the same guard code path as the Claude Code
// hook (guard.Check calls the same policy decision as guard.Evaluate). It
// never runs a command, never creates or signs an approval and never edits
// the policy. The only thing it may write is a "query" ledger row per check,
// and only when the policy sets mcp.record_queries.
//
// Only the small subset of MCP that these tools need is implemented:
// initialize, notifications/initialized, ping, tools/list and tools/call.
// The message format follows the MCP specification, revision 2025-06-18
// (https://modelcontextprotocol.io/specification/2025-06-18).
package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"

	"github.com/pigfox/pigfox-guard/internal/guard"
	"github.com/pigfox/pigfox-guard/internal/policy"
)

// MaxLine is the default longest request line the server accepts (1 MiB).
const MaxLine = 1 << 20

// ProtocolVersions are the MCP revisions the server can speak, newest first.
var ProtocolVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

// JSON-RPC 2.0 error codes.
const (
	CodeParse          = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
)

// Answers an agent gets from check_command and check_path.
const (
	DecisionAllow         = "allow"
	DecisionDeny          = "deny"
	DecisionNeedsApproval = "needs_approval"
)

// Server is one MCP session.
type Server struct {
	// Open loads the policy, key and ledger for one tool call. The caller
	// closes the ledger. It should open the ledger read-only unless the
	// policy sets RecordQueries.
	Open func() (*guard.Guard, error)
	// Cwd is the working directory a check uses when the agent gives none,
	// and the base for a relative one.
	Cwd string
	// Version is reported in serverInfo.
	Version string
	// MaxLine overrides the 1 MiB request line limit (for tests).
	MaxLine int

	client string
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

var null = json.RawMessage("null")

// Serve reads requests from r and writes responses to w until r ends. Bad
// input gets a JSON-RPC error and the server keeps going; only a read or
// write failure stops it.
func (s *Server) Serve(r io.Reader, w io.Writer) error {
	max := s.MaxLine
	if max <= 0 {
		max = MaxLine
	}
	br := bufio.NewReader(r)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for {
		line, tooLong, err := readLine(br, max)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		var resp *response
		if tooLong {
			resp = errResp(null, CodeInvalidRequest, fmt.Sprintf("request line is longer than %d bytes", max))
		} else if len(bytes.TrimSpace(line)) > 0 {
			resp = s.handle(line)
		}
		if resp != nil {
			if werr := enc.Encode(resp); werr != nil {
				return werr
			}
		}
		if err != nil {
			return nil
		}
	}
}

// readLine reads one line without its newline. A line longer than max is
// read to its end and dropped, and tooLong is set.
func readLine(br *bufio.Reader, max int) (line []byte, tooLong bool, err error) {
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			line = append(line, chunk...)
			if len(bytes.TrimSuffix(line, []byte("\n"))) > max {
				tooLong, line = true, nil
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return bytes.TrimSuffix(line, []byte("\n")), tooLong, err
	}
}

func errResp(id json.RawMessage, code int, msg string) *response {
	return &response{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}}
}

func okResp(id json.RawMessage, result any) *response {
	return &response{JSONRPC: "2.0", ID: id, Result: result}
}

// validID reports whether id is a JSON string or number.
func validID(id json.RawMessage) bool {
	var v any
	_ = json.Unmarshal(id, &v) // id came from a successful decode
	switch v.(type) {
	case string, float64:
		return true
	}
	return false
}

// handle answers one message; nil means no response (a notification).
func (s *Server) handle(line []byte) *response {
	trimmed := bytes.TrimSpace(line)
	if trimmed[0] == '[' {
		if !json.Valid(trimmed) {
			return errResp(null, CodeParse, "parse error: the line is not valid JSON")
		}
		return errResp(null, CodeInvalidRequest, "batch requests are not supported")
	}
	var req request
	if err := json.Unmarshal(trimmed, &req); err != nil {
		var syn *json.SyntaxError
		if errors.As(err, &syn) {
			return errResp(null, CodeParse, "parse error: the line is not valid JSON")
		}
		return errResp(null, CodeInvalidRequest, "invalid request: "+err.Error())
	}
	if req.ID == nil { // a notification: never answered
		return nil
	}
	if !validID(req.ID) {
		return errResp(null, CodeInvalidRequest, "invalid request: id must be a string or a number")
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		return errResp(req.ID, CodeInvalidRequest, `invalid request: jsonrpc must be "2.0" and method must be set`)
	}
	switch req.Method {
	case "initialize":
		return okResp(req.ID, s.initialize(req.Params))
	case "ping":
		return okResp(req.ID, struct{}{})
	case "tools/list":
		return okResp(req.ID, map[string]any{"tools": Tools})
	case "tools/call":
		return s.call(req.ID, req.Params)
	}
	return errResp(req.ID, CodeMethodNotFound, fmt.Sprintf("method not found: %q", req.Method))
}

var clientRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func (s *Server) initialize(params json.RawMessage) map[string]any {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
		ClientInfo      struct {
			Name string `json:"name"`
		} `json:"clientInfo"`
	}
	_ = json.Unmarshal(params, &p) // every field is optional here
	if name := clientRe.ReplaceAllString(p.ClientInfo.Name, "-"); name != "" {
		if len(name) > 64 {
			name = name[:64]
		}
		s.client = name
	}
	version := ProtocolVersions[0]
	for _, v := range ProtocolVersions {
		if v == p.ProtocolVersion {
			version = v
		}
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]any{"name": "pigfox-guard", "version": s.Version},
		"instructions": "pigfox-guard answers whether this project's policy allows a command or a file access before you try it. " +
			"Call check_command or check_path first; a deny will also be refused when you try. The server never runs anything.",
	}
}

func (s *Server) actor() string {
	if s.client == "" {
		return "mcp"
	}
	return "mcp:" + s.client
}

// toolResult is a tools/call result: the answer as JSON text plus the same
// object as structured content.
func toolResult(v any, isError bool) map[string]any {
	b, _ := json.Marshal(v) // maps and structs of strings, ints and bools
	return map[string]any{
		"content":           []map[string]any{{"type": "text", "text": string(b)}},
		"structuredContent": v,
		"isError":           isError,
	}
}

func toolError(msg string) map[string]any {
	return toolResult(map[string]any{"error": msg}, true)
}

func (s *Server) call(id, params json.RawMessage) *response {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.Name == "" {
		return errResp(id, CodeInvalidParams, "invalid params: tools/call needs a name")
	}
	run, ok := handlers[p.Name]
	if !ok {
		return errResp(id, CodeInvalidParams, fmt.Sprintf("unknown tool: %q", p.Name))
	}
	args := map[string]any{}
	if len(p.Arguments) > 0 && string(p.Arguments) != "null" {
		if err := json.Unmarshal(p.Arguments, &args); err != nil {
			return errResp(id, CodeInvalidParams, "invalid params: arguments must be an object")
		}
	}
	g, err := s.Open()
	if err != nil {
		return okResp(id, toolError(err.Error()))
	}
	defer g.Ledger.Close()
	out, err := run(s, g, args)
	if err != nil {
		return okResp(id, toolError(err.Error()))
	}
	return okResp(id, toolResult(out, false))
}

var handlers = map[string]func(*Server, *guard.Guard, map[string]any) (any, error){
	"check_command":         (*Server).checkCommand,
	"check_path":            (*Server).checkPath,
	"list_approvals_needed": (*Server).listApprovals,
	"verify_ledger":         (*Server).verifyLedger,
}

func argString(args map[string]any, name string, required bool) (string, error) {
	v, ok := args[name]
	if !ok {
		if required {
			return "", fmt.Errorf("argument %q is required", name)
		}
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("argument %q must be a string", name)
	}
	return s, nil
}

func (s *Server) cwd(args map[string]any) (string, error) {
	c, err := argString(args, "cwd", false)
	if err != nil {
		return "", err
	}
	if c == "" {
		return s.Cwd, nil
	}
	if !filepath.IsAbs(c) {
		c = filepath.Join(s.Cwd, c)
	}
	return filepath.Clean(c), nil
}

// Answer is what check_command and check_path return.
type Answer struct {
	Decision      string `json:"decision"`
	PolicyOutcome string `json:"policy_outcome"`
	Rule          string `json:"rule,omitempty"`
	Reason        string `json:"reason"`
	ApprovalID    string `json:"approval_id,omitempty"`
	Approval      string `json:"approval,omitempty"`
	Next          string `json:"next,omitempty"`
}

// AnswerOf turns a guard result into the MCP answer.
func AnswerOf(r guard.Result) Answer {
	a := Answer{Decision: r.Outcome, PolicyOutcome: r.Outcome, Rule: r.Rule, Reason: r.Reason, ApprovalID: r.ApprovalID}
	switch r.Outcome {
	case policy.Ask:
		a.Decision, a.Approval = DecisionNeedsApproval, "confirm"
		a.Next = "the agent runtime will ask the person at the keyboard to confirm this call"
	case policy.Approval:
		a.Decision, a.Approval = DecisionNeedsApproval, "signed"
		if r.ApprovalID == "" {
			a.Next = "trying the call records a request and refuses it with an approval id; a person then runs `pigfox-guard approve <id> --by <name>` and the identical call passes once"
		} else {
			a.Next = fmt.Sprintf("a person must run `pigfox-guard approve %s --by <name>`; then the identical call passes once", r.ApprovalID)
		}
	}
	return a
}

func (s *Server) check(g *guard.Guard, c guard.Call, via string) (any, error) {
	c.Actor = s.actor()
	res, err := g.Check(c)
	if err != nil {
		return nil, err
	}
	if g.Policy.RecordQueries {
		if err := g.RecordQuery(c, res, via); err != nil {
			return nil, err
		}
	}
	return AnswerOf(res), nil
}

func (s *Server) checkCommand(g *guard.Guard, args map[string]any) (any, error) {
	cmd, err := argString(args, "command", true)
	if err != nil {
		return nil, err
	}
	cwd, err := s.cwd(args)
	if err != nil {
		return nil, err
	}
	return s.check(g, guard.Call{Tool: "Bash", Input: map[string]any{"command": cmd}, Cwd: cwd}, "check_command")
}

// checkPath, like checkCommand, leaves an empty value to the policy, which
// refuses it exactly as the hook would.
func (s *Server) checkPath(g *guard.Guard, args map[string]any) (any, error) {
	path, err := argString(args, "path", true)
	if err != nil {
		return nil, err
	}
	intent, err := argString(args, "intent", true)
	if err != nil {
		return nil, err
	}
	tool := map[string]string{"read": "Read", "write": "Write"}[intent]
	if tool == "" {
		return nil, fmt.Errorf(`argument "intent" must be "read" or "write", got %q`, intent)
	}
	cwd, err := s.cwd(args)
	if err != nil {
		return nil, err
	}
	return s.check(g, guard.Call{Tool: tool, Input: map[string]any{"file_path": path}, Cwd: cwd}, "check_path")
}

// PendingRequest is one call waiting for a human approval.
type PendingRequest struct {
	ApprovalID  string `json:"approval_id"`
	RequestedAt string `json:"requested_at"`
	Actor       string `json:"actor"`
	Tool        string `json:"tool"`
	Target      string `json:"target"`
	Reason      string `json:"reason"`
}

func (s *Server) listApprovals(g *guard.Guard, _ map[string]any) (any, error) {
	rows, err := g.Pending()
	if err != nil {
		return nil, err
	}
	out := []PendingRequest{}
	for _, r := range rows { // approval forms are command forms
		out = append(out, PendingRequest{r.ApprovalID, r.TS, r.Actor, r.Tool, r.Command, r.Reason})
	}
	return map[string]any{"count": len(out), "pending": out}, nil
}

func (s *Server) verifyLedger(g *guard.Guard, _ map[string]any) (any, error) {
	c, err := g.Verify()
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok": c.OK(), "chain_ok": c.Chain.OK, "rows": c.Chain.Rows, "head": c.Chain.Head,
		"bad_seq": c.Chain.BadSeq, "problem": c.Chain.Problem, "bad_approval_signatures": append([]int64{}, c.BadApproval...),
	}, nil
}
